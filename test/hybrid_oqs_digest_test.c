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
 *   M  no digest: the message itself.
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
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"    /* hybrid_test_other_digest */

static int tests, passed, failed, skipped;

#define HPROP "provider=hybrid"

static const char *const digests[] = { "SHA256", "SHA384", "SHA512",
                                       "SHA3-256" };
#define N_DIGESTS (sizeof(digests) / sizeof(digests[0]))

static const unsigned char msg[] = "hybrid signature under a caller digest";

/* One side of a cross: a library context and the property query that pins
 * the provider under test there. */
typedef struct {
    OSSL_LIB_CTX *ctx;
    const char *prop;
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
    if (with_hybrid && hybrid_test_load(c, "hybrid") == NULL)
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
    o = (SIDE){ octx, NULL };
    h = (SIDE){ hctx, HPROP };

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

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);
    hybrid_test_libctx_free(octx);
    hybrid_test_libctx_free(hctx);
    return failed == 0 ? 0 : 1;
}
