/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Hybrid digest-sign under a caller digest vs oqsprovider. Naming a digest
 * makes a hybrid sign H(message) in place of the message; OpenSSL's CMS before
 * 3.5 always names one (the SignerInfo digestAlgorithm) and drives digest-sign
 * through update/final.
 *
 * Each provider runs in its own library context, so no fetch can select the
 * other's implementation of the same name:
 *   O  default + oqsprovider
 *   H  default + oqsprovider (PQ halves it alone serves) + hybrid
 * Keys cross between contexts as SubjectPublicKeyInfo.
 *
 * For every hybrid signature oqsprovider also serves, in both directions:
 *   D  one-shot digest-sign naming SHA-256, SHA-384, SHA-512 and SHA3-256:
 *      each provider verifies the other's signature under the same digest,
 *      and not under another digest;
 *   S  the same through update/final (as CMS signs), SHA-512;
 *   M  no digest: the message itself;
 *   C  CMS SignedData (signed attributes, SHA-512, detached content) from a
 *      self-signed certificate: each provider verifies the other's, and
 *      rejects it over different content. Before 3.5 CMS names the digest and
 *      streams digest-sign; from 3.5 it passes none.
 *
 * Skipped wholesale when oqsprovider is unavailable.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/cms.h>
#include <openssl/x509.h>
#include "hybrid_prov.h"
#include "cert_util.h"   /* hybrid_test_cert_set_cn, hybrid_test_sigid_registered */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"    /* hybrid_test_other_digest */

static int tests, passed, failed, skipped, cms_crossed, cms_skipped;

/* The name the hybrid provider is loaded under (new_side_ctx). */
#define HNAME "hybrid"
#define HPROP "provider=" HNAME

static const char *const digests[] = { "SHA256", "SHA384", "SHA512",
                                       "SHA3-256" };
#define N_DIGESTS (sizeof(digests) / sizeof(digests[0]))

static const unsigned char msg[] = "hybrid signature under a caller digest";

/* One side of a cross: a library context and the property query that pins
 * the provider under test there. */
typedef struct {
    OSSL_LIB_CTX *ctx;
    const char *prop;
    /* What CMS and certificates there fetch under. CMS applies it to every
     * fetch, including SHA-512, which only the default provider serves, so the
     * hybrid side can only prefer the hybrid provider, not require it; the
     * keys pin the provider (key_from). */
    const char *cmsprop;
} SIDE;

static OSSL_LIB_CTX *new_side_ctx(const char *mods, int with_hybrid)
{
    OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();

    if (c == NULL)
        return NULL;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(c, mods);
    if (hybrid_test_load(c, "default") == NULL
            || hybrid_test_load(c, "oqsprovider") == NULL)
        goto err;
    if (with_hybrid && hybrid_test_load(c, HNAME) == NULL)
        goto err;
    ERR_clear_error();
    return c;
err:
    hybrid_test_libctx_free(c);
    return NULL;
}

/* Generic keygen: EVP_PKEY_Q_keygen takes only built-in key types before 3.5. */
static EVP_PKEY *keygen(const SIDE *s, const char *alg)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(s->ctx, alg, s->prop);
    EVP_PKEY *k = NULL;

    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
            || EVP_PKEY_keygen(g, &k) <= 0) {
        EVP_PKEY_free(k);
        k = NULL;
    }
    EVP_PKEY_CTX_free(g);
    ERR_clear_error();
    return k;
}

/* `k`'s public key, moved into side `to` through its SPKI DER. */
static EVP_PKEY *move_pub(EVP_PKEY *k, const SIDE *from, const SIDE *to)
{
    OSSL_ENCODER_CTX *ec = OSSL_ENCODER_CTX_new_for_pkey(
        k, EVP_PKEY_PUBLIC_KEY, "DER", "SubjectPublicKeyInfo", from->prop);
    OSSL_DECODER_CTX *dc = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    size_t len = 0;
    EVP_PKEY *v = NULL;

    if (ec == NULL || OSSL_ENCODER_to_data(ec, &der, &len) <= 0)
        goto end;
    dc = OSSL_DECODER_CTX_new_for_pkey(&v, "DER", "SubjectPublicKeyInfo",
                                       NULL, EVP_PKEY_PUBLIC_KEY, to->ctx,
                                       to->prop);
    p = der;
    if (dc == NULL || OSSL_DECODER_from_data(dc, &p, &len) <= 0) {
        EVP_PKEY_free(v);
        v = NULL;
    }
end:
    OSSL_DECODER_CTX_free(dc);
    OSSL_ENCODER_CTX_free(ec);
    OPENSSL_free(der);
    ERR_clear_error();
    return v;
}

/* Digest-sign `m` under `md` (NULL: none) into a new *sig (size-queried). */
static int md_sign(const SIDE *s, EVP_PKEY *k, const char *md,
                   const unsigned char *m, size_t mlen,
                   unsigned char **sig, size_t *siglen)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int r = c != NULL
            && EVP_DigestSignInit_ex(c, NULL, md, s->ctx, s->prop, k, NULL) > 0
            && EVP_DigestSign(c, NULL, siglen, m, mlen) > 0
            && (*sig = OPENSSL_malloc(*siglen)) != NULL
            && EVP_DigestSign(c, *sig, siglen, m, mlen) > 0;

    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return r;
}

static int md_verify(const SIDE *s, EVP_PKEY *k, const char *md,
                     const unsigned char *m, size_t mlen,
                     const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int r = c != NULL
            && EVP_DigestVerifyInit_ex(c, NULL, md, s->ctx, s->prop, k,
                                       NULL) > 0
            && EVP_DigestVerify(c, sig, siglen, m, mlen) == 1;

    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return r;
}

/* Bytes fed per update on the streaming path: several updates per message. */
#define STREAM_CHUNK 7

/* The streaming twins of md_sign/md_verify: update in chunks, then final. */
static int md_sign_stream(const SIDE *s, EVP_PKEY *k, const char *md,
                          const unsigned char *m, size_t mlen,
                          unsigned char **sig, size_t *siglen)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t off;
    int r = c != NULL
            && EVP_DigestSignInit_ex(c, NULL, md, s->ctx, s->prop, k, NULL) > 0;

    for (off = 0; r && off < mlen; off += STREAM_CHUNK)
        r = EVP_DigestSignUpdate(c, m + off, mlen - off < STREAM_CHUNK
                                             ? mlen - off : STREAM_CHUNK) > 0;
    r = r && EVP_DigestSignFinal(c, NULL, siglen) > 0
        && (*sig = OPENSSL_malloc(*siglen)) != NULL
        && EVP_DigestSignFinal(c, *sig, siglen) > 0;
    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return r;
}

static int md_verify_stream(const SIDE *s, EVP_PKEY *k, const char *md,
                            const unsigned char *m, size_t mlen,
                            const unsigned char *sig, size_t siglen)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t off;
    int r = c != NULL
            && EVP_DigestVerifyInit_ex(c, NULL, md, s->ctx, s->prop, k,
                                       NULL) > 0;

    for (off = 0; r && off < mlen; off += STREAM_CHUNK)
        r = EVP_DigestVerifyUpdate(c, m + off, mlen - off < STREAM_CHUNK
                                               ? mlen - off : STREAM_CHUNK) > 0;
    r = r && EVP_DigestVerifyFinal(c, sig, siglen) == 1;
    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return r;
}

typedef enum { MODE_ONESHOT, MODE_STREAM } MODE;

/*
 * Sign on `s` with a fresh key, verify on `v` with its public key (smd/vmd:
 * the signer's and verifier's digest, NULL for none). 1 iff it verifies; -1 if
 * the signer failed (a setup error, not a verdict).
 */
static int cross(const char *alg, const SIDE *s, const SIDE *v, MODE mode,
                 const char *smd, const char *vmd)
{
    EVP_PKEY *sk = keygen(s, alg), *vk = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int r = -1;

    if (sk == NULL || (vk = move_pub(sk, s, v)) == NULL)
        goto end;
    if (mode == MODE_STREAM) {
        if (!md_sign_stream(s, sk, smd, msg, sizeof(msg), &sig, &siglen))
            goto end;
        r = md_verify_stream(v, vk, vmd, msg, sizeof(msg), sig, siglen);
    } else {
        if (!md_sign(s, sk, smd, msg, sizeof(msg), &sig, &siglen))
            goto end;
        r = md_verify(v, vk, vmd, msg, sizeof(msg), sig, siglen);
    }
end:
    OPENSSL_free(sig);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(vk);
    return r;
}

/* CMS cross verdicts beyond cross()'s 1/0/-1. */
#define CMS_SKIP 2

static const unsigned char cms_content[] = "hybrid CMS SignedData payload";

/* 1 iff `k` comes from provider `want` (NULL: any). CMS signs and verifies
 * with the provider of the key it is handed, so this pins which provider an
 * operation uses even where both serve the name. */
static int key_from(const EVP_PKEY *k, const char *want)
{
    const char *got = OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(k));

    if (want == NULL || strcmp(got, want) == 0)
        return 1;
    printf("(key from %s, not %s) ", got, want);
    return 0;
}

static int der_of_cms(CMS_ContentInfo *cms, unsigned char **der, long *len)
{
    int n = i2d_CMS_ContentInfo(cms, der);

    *len = n;
    return n > 0;
}

/* CMS DER verified on `v` over `content`, against the signer's certificate
 * (also re-decoded on `v`). 1 iff it verifies. */
static int cms_verify_on(const SIDE *v, const unsigned char *cder, long clen,
                         const unsigned char *xder, long xlen,
                         const unsigned char *content, size_t contentlen,
                         const char *want_prov)
{
    CMS_ContentInfo *cms = CMS_ContentInfo_new_ex(v->ctx, v->cmsprop);
    X509 *x = X509_new_ex(v->ctx, v->cmsprop);
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *certs = sk_X509_new_null();
    BIO *in = BIO_new_mem_buf(content, (int)contentlen);
    const unsigned char *p;
    EVP_PKEY *pub;
    int r = 0;

    p = cder;
    if (cms == NULL || d2i_CMS_ContentInfo(&cms, &p, clen) == NULL)
        goto end;
    p = xder;
    if (x == NULL || d2i_X509(&x, &p, xlen) == NULL
            || (pub = X509_get0_pubkey(x)) == NULL)
        goto end;
    /* The verifying key must be the side's own, not a co-loaded provider's. */
    if (!key_from(pub, want_prov))
        goto end;
    if (store == NULL || certs == NULL || in == NULL
            || X509_STORE_add_cert(store, x) <= 0 || !sk_X509_push(certs, x))
        goto end;
    X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);
    r = CMS_verify(cms, certs, store, in, NULL, CMS_BINARY | CMS_NOINTERN) > 0;
end:
    BIO_free(in);
    sk_X509_free(certs);
    X509_STORE_free(store);
    X509_free(x);
    CMS_ContentInfo_free(cms);
    ERR_clear_error();
    return r;
}

/*
 * A fresh key and self-signed certificate on `s`, a detached SignedData over
 * cms_content with signed attributes and SHA-512, verified on `v`. The signing
 * and verifying keys must come from `s_prov` and `v_prov` (NULL: any). 1 iff
 * it verifies over cms_content
 * and not over other content; 0 otherwise; -1 if the signer failed; CMS_SKIP if
 * this CMS cannot name the signature (see hybrid_test_sigid_registered).
 */
static int cms_cross(const char *alg, const SIDE *s, const SIDE *v,
                     const char *s_prov, const char *v_prov)
{
    static const unsigned char other[] = "different CMS payload";
    const unsigned int flags = CMS_BINARY | CMS_PARTIAL | CMS_DETACHED;
    EVP_PKEY *sk = keygen(s, alg);
    X509 *x = NULL;
    CMS_ContentInfo *cms = NULL;
    BIO *in = NULL;
    unsigned char *cder = NULL, *xder = NULL;
    long clen = 0;
    int xlen, r = -1;

    if (sk == NULL || !key_from(sk, s_prov)
            || (x = X509_new_ex(s->ctx, s->cmsprop)) == NULL
            || !X509_set_version(x, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1)
            || X509_gmtime_adj(X509_getm_notBefore(x), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(x), 86400L) == NULL
            || !X509_set_pubkey(x, sk)
            || !hybrid_test_cert_set_cn(x, "hybrid-cms-cross")
            || X509_sign(x, sk, NULL) == 0
            || (xlen = i2d_X509(x, &xder)) <= 0)
        goto end;
    in = BIO_new_mem_buf(cms_content, sizeof(cms_content) - 1);
    cms = CMS_sign_ex(NULL, NULL, NULL, in, flags, s->ctx, s->cmsprop);
    if (in == NULL || cms == NULL)
        goto end;
    if (CMS_add1_signer(cms, x, sk, EVP_sha512(), CMS_BINARY) == NULL) {
        if (!hybrid_test_sigid_registered(sk, NID_sha512))
            r = CMS_SKIP;
        goto end;
    }
    if (CMS_final(cms, in, NULL, flags) <= 0 || !der_of_cms(cms, &cder, &clen))
        goto end;
    r = cms_verify_on(v, cder, clen, xder, xlen, cms_content,
                      sizeof(cms_content) - 1, v_prov)
        && !cms_verify_on(v, cder, clen, xder, xlen, other,
                          sizeof(other) - 1, v_prov);
end:
    OPENSSL_free(cder);
    OPENSSL_free(xder);
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    X509_free(x);
    EVP_PKEY_free(sk);
    ERR_clear_error();
    return r;
}

#define EXPECT(cond, what)                                                   \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("FAIL: %s\n", what);                                      \
            ERR_print_errors_fp(stdout);                                     \
            ok = 0;                                                          \
            goto end;                                                        \
        }                                                                    \
    } while (0)

static void check_cross(const char *alg, const SIDE *o, const SIDE *h)
{
    const char *smd = "SHA512";
    char what[160];
    int c1, c2;
    size_t i;
    int ok = 1;

    tests++;
    printf("  %-26s hybrid<->oqsprovider ... ", alg);
    fflush(stdout);

    for (i = 0; i < N_DIGESTS; i++) {
        const char *md = digests[i], *alt = hybrid_test_other_digest(md);

        snprintf(what, sizeof(what), "D: oqs %s sig -> hybrid", md);
        EXPECT(cross(alg, o, h, MODE_ONESHOT, md, md) == 1, what);
        snprintf(what, sizeof(what), "D: hybrid %s sig -> oqs", md);
        EXPECT(cross(alg, h, o, MODE_ONESHOT, md, md) == 1, what);
        snprintf(what, sizeof(what), "D: hybrid %s sig verified under %s",
                 md, alt);
        EXPECT(cross(alg, h, o, MODE_ONESHOT, md, alt) == 0, what);
        snprintf(what, sizeof(what),
                 "D: oqs %s sig verified by hybrid under %s", md, alt);
        EXPECT(cross(alg, o, h, MODE_ONESHOT, md, alt) == 0, what);
    }
    EXPECT(cross(alg, o, h, MODE_STREAM, smd, smd) == 1,
           "S: oqs streamed sig -> hybrid");
    EXPECT(cross(alg, h, o, MODE_STREAM, smd, smd) == 1,
           "S: hybrid streamed sig -> oqs");
    EXPECT(cross(alg, h, h, MODE_STREAM, smd, NULL) == 0,
           "S: hybrid streamed sig verified over the message");
    EXPECT(cross(alg, o, h, MODE_ONESHOT, NULL, NULL) == 1,
           "M: oqs message sig -> hybrid");
    EXPECT(cross(alg, h, o, MODE_ONESHOT, NULL, NULL) == 1,
           "M: hybrid message sig -> oqs");

    /* C: our side of each CMS cross must be served by this provider, not by
     * oqsprovider co-loaded there for the PQ halves (key_from). */
    c1 = cms_cross(alg, o, h, NULL, HNAME);
    c2 = cms_cross(alg, h, o, HNAME, NULL);
    if (c1 == CMS_SKIP || c2 == CMS_SKIP) {
        printf("(CMS skipped: no registered sha512 signature OID) ");
        cms_skipped++;
    } else {
        EXPECT(c1 == 1, "C: oqs CMS SignedData -> hybrid");
        EXPECT(c2 == 1, "C: hybrid CMS SignedData -> oqs");
        cms_crossed++;
    }
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
}

int main(void)
{
    const char *mods = getenv("OPENSSL_MODULES");
    OSSL_LIB_CTX *octx, *hctx;
    SIDE o, h;
    int crossed = 0;
    size_t i;

    if ((octx = new_side_ctx(mods, 0)) == NULL) {
        printf("oqsprovider unavailable -- SKIPPING caller-digest interop\n");
        return 0;
    }
    if ((hctx = new_side_ctx(mods, 1)) == NULL) {
        fprintf(stderr, "failed to load the hybrid provider\n");
        ERR_print_errors_fp(stderr);
        hybrid_test_libctx_free(octx);
        return 1;
    }
    o = (SIDE){ octx, NULL, NULL };
    h = (SIDE){ hctx, HPROP, "?" HPROP };

    printf("Hybrid digest-sign under a caller digest vs oqsprovider "
           "(%zu hybrid signatures)\n", (size_t)HYBRID_SIG_ALG_COUNT);
    printf("=================================================================="
           "\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const char *alg = hybrid_sig_table[i].hybrid_name;
        EVP_PKEY *probe = keygen(&o, alg);

        if (probe != NULL) {
            check_cross(alg, &o, &h);
            crossed = 1;
        } else {
            printf("  %-26s SKIP (oqsprovider does not serve it)\n", alg);
            skipped++;
        }
        EVP_PKEY_free(probe);
    }
    if (!crossed) {
        /* Nothing crossed. Fine where this build serves no hybrid signature
         * (KEM-only OpenSSL); otherwise the cross never ran, so fail rather
         * than pass on skips alone. */
        EVP_SIGNATURE *any = HYBRID_SIG_ALG_COUNT > 0
            ? EVP_SIGNATURE_fetch(hctx, hybrid_sig_table[0].hybrid_name, HPROP)
            : NULL;

        tests++;
        if (any != NULL) {
            printf("  FAIL: hybrid signatures are served but none crossed "
                   "with oqsprovider\n");
            failed++;
        } else {
            printf("  no hybrid signature served here: nothing to cross\n");
            tests--;
        }
        EVP_SIGNATURE_free(any);
        ERR_clear_error();
    }

    /* Rows crossed but none through CMS: the C check never ran. */
    if (crossed && cms_crossed == 0) {
        printf("  FAIL: rows crossed but none crossed through CMS "
               "(%d skipped)\n", cms_skipped);
        tests++;
        failed++;
    }
    printf("\nResults: %d/%d passed, %d failed, %d skipped; CMS crossed for "
           "%d rows, skipped for %d\n", passed, tests, failed, skipped,
           cms_crossed, cms_skipped);
    hybrid_test_libctx_free(octx);
    hybrid_test_libctx_free(hctx);
    return failed == 0 ? 0 : 1;
}
