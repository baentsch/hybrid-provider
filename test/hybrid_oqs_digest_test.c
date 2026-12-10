/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Hybrid digest-sign under a caller digest vs each peer provider
 * (HYBRID_TEST_EXP_PEERS, prov_util.h; e.g. oqsprovider). Naming a digest
 * makes a hybrid sign H(message) in place of the message; OpenSSL's CMS before
 * 3.5 always names one (the SignerInfo digestAlgorithm) and drives digest-sign
 * through update/final.
 *
 * Each provider runs in its own library context, so no fetch can select the
 * other's implementation of the same name:
 *   O  default + the peer
 *   H  default + the peer (PQ halves it alone serves) + hybrid
 * Keys cross between contexts as SubjectPublicKeyInfo; the hybrid side's keys
 * must come from this provider (key_from).
 *
 * For every hybrid signature the peer also serves, in both directions, under
 * the shortest and the longest digest the library provides that a hybrid takes
 * and CMS can name (a NID, a fixed output length and an OID,
 * hybrid_test_digest_extremes). Both providers feed any such digest's output
 * into the same code, so only its length can matter; the acceptance rule
 * itself is checked for every provided digest by hybrid_op_neg_test.
 *   D  one-shot digest-sign: the other provider verifies under the same
 *      digest (that it verifies under no other is hybrid_op_neg_test's);
 *   S  the same through update/final (as CMS before 3.5 signs);
 *   C  CMS SignedData (signed attributes, detached content, self-signed signer
 *      certificate): the other provider verifies it, and rejects it over
 *      different content. Before 3.5 CMS names the digest and streams
 *      digest-sign; from 3.5 it passes none. A digest is skipped for C only
 *      where that CMS cannot name the signature (hybrid_test_sigid_registered).
 * And once without a digest:
 *   M  the message itself.
 *
 * Fails when a configured peer is unavailable: an interop test that cannot
 * reach its peer has tested nothing. A peer that registers none of our hybrid
 * signatures (PQ-only, e.g. oqsprovider with OQS_CEDE_HYBRIDS, which leaves the
 * hybrids to this provider) has no counterpart to cross and is skipped, saying
 * so; one that registers them but crosses none fails.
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
#include "key_util.h"    /* hybrid_test_digests, hybrid_test_digest_extremes */
#include "avail_util.h"  /* hybrid_test_unavailable */

static int tests, passed, failed, skipped;
/* (row, digest) pairs crossed or skipped through CMS. */
static int cms_crossed, cms_skipped;

/* The peer provider of the current run (one run per configured peer). */
static const char *peer = "";

/* The name the hybrid provider is loaded under (new_side_ctx). */
#define HNAME "hybrid"
#define HPROP HYBRID_TEST_PROPQ

static const unsigned char msg[] = "hybrid signature under a caller digest";
static const unsigned char cms_content[] = "hybrid CMS SignedData payload";
static const unsigned char other_content[] = "different CMS payload";

/* One side of a cross: a library context and the property query that pins
 * the provider under test there. */
typedef struct {
    OSSL_LIB_CTX *ctx;
    const char *prop;
    /* What CMS and certificates there fetch under. CMS applies it to every
     * fetch, including the digest, which only the default provider serves, so
     * the hybrid side can only prefer the hybrid provider, not require it; the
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
    if (hybrid_test_load_platform(c) == NULL
            || hybrid_test_require_peer(c, peer, "hybrid_oqs_digest_test")
               == NULL)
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

static int sig_sign(MODE mode, const SIDE *s, EVP_PKEY *k, const char *md,
                    unsigned char **sig, size_t *siglen)
{
    return mode == MODE_STREAM
        ? md_sign_stream(s, k, md, msg, sizeof(msg), sig, siglen)
        : md_sign(s, k, md, msg, sizeof(msg), sig, siglen);
}

static int sig_verify(MODE mode, const SIDE *v, EVP_PKEY *k, const char *md,
                      const unsigned char *sig, size_t siglen)
{
    return mode == MODE_STREAM
        ? md_verify_stream(v, k, md, msg, sizeof(msg), sig, siglen)
        : md_verify(v, k, md, msg, sizeof(msg), sig, siglen);
}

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

/* CMS verdict beyond 1/0/-1: this CMS cannot name the signature. */
#define CMS_SKIP 2

/*
 * One direction of a cross: a key made on `s` (from provider s_prov, NULL:
 * any), its public key and self-signed certificate on `v` (key from v_prov).
 * Made once per row and reused for every digest.
 */
typedef struct {
    const SIDE *s, *v;
    const char *s_prov, *v_prov;
    const char *what;   /* "peer -> hybrid" or "hybrid -> peer" */
    EVP_PKEY *sk, *vk;
    X509 *x;            /* on s */
    unsigned char *xder;
    int xlen;
} LEG;

static void leg_free(LEG *l)
{
    EVP_PKEY_free(l->sk);
    EVP_PKEY_free(l->vk);
    X509_free(l->x);
    OPENSSL_free(l->xder);
}

static int leg_init(LEG *l, const char *alg, const SIDE *s, const SIDE *v,
                    const char *s_prov, const char *v_prov, const char *what)
{
    memset(l, 0, sizeof(*l));
    l->s = s; l->v = v; l->s_prov = s_prov; l->v_prov = v_prov;
    l->what = what;
    if ((l->sk = keygen(s, alg)) == NULL || !key_from(l->sk, s_prov)
            || (l->vk = move_pub(l->sk, s, v)) == NULL
            || !key_from(l->vk, v_prov)
            || (l->x = X509_new_ex(s->ctx, s->cmsprop)) == NULL
            || !X509_set_version(l->x, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(l->x), 1)
            || X509_gmtime_adj(X509_getm_notBefore(l->x), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(l->x),
                               HYBRID_TEST_CERT_VALIDITY_SECS) == NULL
            || !X509_set_pubkey(l->x, l->sk)
            || !hybrid_test_cert_set_cn(l->x, "hybrid-cms-cross")
            || X509_sign(l->x, l->sk, NULL) == 0
            || (l->xlen = i2d_X509(l->x, &l->xder)) <= 0) {
        ERR_clear_error();
        return 0;
    }
    return 1;
}

/*
 * Sign under `md` (NULL: none) on the leg's signer, verify under it on its
 * verifier: 1 iff it verifies; 0 otherwise; -1 if signing failed. That a
 * signature verifies only under its own digest is hybrid_op_neg_test's.
 */
static int leg_digest(const LEG *l, MODE mode, const char *md)
{
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int r = -1;

    if (sig_sign(mode, l->s, l->sk, md, &sig, &siglen))
        r = sig_verify(mode, l->v, l->vk, md, sig, siglen);
    OPENSSL_free(sig);
    return r;
}

/*
 * A detached SignedData over cms_content under `md`, signed on the leg's
 * signer and verified on its verifier: 1 iff it verifies, and not over
 * other_content; 0 otherwise; -1 if signing failed; CMS_SKIP if this CMS
 * cannot name the signature.
 */
static int leg_cms(const LEG *l, const char *md)
{
    const unsigned int flags = CMS_BINARY | CMS_PARTIAL | CMS_DETACHED;
    EVP_MD *mdp = EVP_MD_fetch(l->s->ctx, md, NULL);
    CMS_ContentInfo *cms = NULL;
    BIO *in = BIO_new_mem_buf(cms_content, sizeof(cms_content) - 1);
    unsigned char *cder = NULL;
    long clen = 0;
    int r = -1;

    if (mdp == NULL || in == NULL
            || (cms = CMS_sign_ex(NULL, NULL, NULL, in, flags, l->s->ctx,
                                  l->s->cmsprop)) == NULL)
        goto end;
    if (CMS_add1_signer(cms, l->x, l->sk, mdp, CMS_BINARY) == NULL) {
        if (!hybrid_test_sigid_registered(l->sk, EVP_MD_get_type(mdp)))
            r = CMS_SKIP;
        goto end;
    }
    if (CMS_final(cms, in, NULL, flags) <= 0 || !der_of_cms(cms, &cder, &clen))
        goto end;
    r = cms_verify_on(l->v, cder, clen, l->xder, l->xlen, cms_content,
                      sizeof(cms_content) - 1, l->v_prov)
        && !cms_verify_on(l->v, cder, clen, l->xder, l->xlen, other_content,
                          sizeof(other_content) - 1, l->v_prov);
end:
    OPENSSL_free(cder);
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    EVP_MD_free(mdp);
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

static void check_cross(const char *alg, const SIDE *o, const SIDE *h,
                        const HYBRID_TEST_DIGESTS *ds, const size_t *pick,
                        size_t npick)
{
    LEG legs[2];
    char what[192];
    size_t p, i, j;
    int ok = 1, nc = 0, ns = 0, c;

    /* leg_free() runs on both legs, even when the first leg_init() fails */
    memset(legs, 0, sizeof(legs));
    tests++;
    printf("  %-26s hybrid<->%s ... ", alg, peer);
    fflush(stdout);
    EXPECT(leg_init(&legs[0], alg, o, h, NULL, HNAME, "peer -> hybrid")
           && leg_init(&legs[1], alg, h, o, HNAME, NULL, "hybrid -> peer"),
           "keys and certificates");

    for (j = 0; j < 2; j++) {
        snprintf(what, sizeof(what), "M: %s, no digest", legs[j].what);
        EXPECT(leg_digest(&legs[j], MODE_ONESHOT, NULL) == 1, what);
    }
    for (p = 0; p < npick; p++) {
        const char *md;

        i = pick[p];
        md = ds->d[i].name;
        for (j = 0; j < 2; j++) {
            snprintf(what, sizeof(what), "D: %s, %s", legs[j].what, md);
            EXPECT(leg_digest(&legs[j], MODE_ONESHOT, md) == 1, what);
            snprintf(what, sizeof(what), "S: %s, %s", legs[j].what, md);
            EXPECT(leg_digest(&legs[j], MODE_STREAM, md) == 1, what);
            c = leg_cms(&legs[j], md);
            if (c == CMS_SKIP) {
                ns++;
                continue;
            }
            snprintf(what, sizeof(what), "C: %s, %s", legs[j].what, md);
            EXPECT(c == 1, what);
            nc++;
        }
    }
end:
    leg_free(&legs[0]);
    leg_free(&legs[1]);
    cms_crossed += nc;
    cms_skipped += ns;
    if (ok) {
        printf("PASS (CMS: %d crossed, %d skipped)\n", nc, ns);
        passed++;
    } else {
        failed++;
    }
}

/* One full run against the peer `peer`. Returns 0 on a setup failure. */
static int run_peer(const char *mods)
{
    OSSL_LIB_CTX *octx, *hctx;
    HYBRID_TEST_DIGESTS ds;
    SIDE o, h;
    int crossed = 0, registered = 0;
    size_t i, lo = 0, hi = 0, pick[2], npick;

    if ((octx = new_side_ctx(mods, 0)) == NULL) {
        return 0;               /* reported by hybrid_test_require_peer */
    }
    if ((hctx = new_side_ctx(mods, 1)) == NULL) {
        fprintf(stderr, "failed to load the hybrid provider\n");
        ERR_print_errors_fp(stderr);
        hybrid_test_libctx_free(octx);
        return 0;
    }
    o = (SIDE){ octx, NULL, NULL };
    h = (SIDE){ hctx, HPROP, "?" HPROP };
    if (!hybrid_test_digests(hctx, &ds)) {
        fprintf(stderr, "more digests than HYBRID_TEST_MAX_DIGESTS\n");
        hybrid_test_libctx_free(octx);
        hybrid_test_libctx_free(hctx);
        return 0;
    }
    if (!hybrid_test_digest_extremes(&ds, &lo, &hi)) {
        fprintf(stderr, "no provided digest with a NID, a fixed size and "
                "an OID\n");
        hybrid_test_libctx_free(octx);
        hybrid_test_libctx_free(hctx);
        return 0;
    }
    pick[0] = lo;
    pick[1] = hi;
    npick = lo == hi ? 1 : 2;

    printf("\nHybrid digest-sign under a caller digest vs %s "
           "(%zu hybrid signatures; digests %s (%d bytes), %s (%d bytes))\n",
           peer, (size_t)HYBRID_SIG_ALG_COUNT, ds.d[lo].name, ds.d[lo].size,
           ds.d[hi].name, ds.d[hi].size);
    printf("=================================================================="
           "\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const char *alg = hybrid_sig_table[i].hybrid_name;
        /* Our side first: below OpenSSL 3.2 the provider serves no hybrid
         * signature, and a row needs its PQ base loaded. */
        const char *why = hybrid_test_unavailable(hctx, hctx, alg);
        EVP_PKEY *probe;

        registered += hybrid_test_registers(octx, peer, OSSL_OP_SIGNATURE, alg);
        if (why != NULL) {
            printf("  %-26s SKIP (%s)\n", alg, why);
            skipped++;
            continue;
        }
        probe = keygen(&o, alg);
        if (probe != NULL) {
            check_cross(alg, &o, &h, &ds, pick, npick);
            crossed = 1;
        } else {
            printf("  %-26s SKIP (%s does not serve it)\n", alg, peer);
            skipped++;
        }
        EVP_PKEY_free(probe);
    }
    if (!crossed) {
        /* Nothing crossed. Fine where this build serves no hybrid signature
         * (KEM-only OpenSSL), or where the peer registers none of ours
         * (PQ-only peer: no counterpart); otherwise the cross never ran, so
         * fail rather than pass on skips alone. */
        EVP_SIGNATURE *any = HYBRID_SIG_ALG_COUNT > 0
            ? EVP_SIGNATURE_fetch(hctx, hybrid_sig_table[0].hybrid_name, HPROP)
            : NULL;

        tests++;
        if (any != NULL && registered == 0) {
            printf("  %s registers none of our hybrid signatures (PQ-only "
                   "peer): nothing to cross\n", peer);
            tests--;
        } else if (any != NULL) {
            printf("  FAIL: %s registers %d of our hybrid signatures but none "
                   "crossed\n", peer, registered);
            failed++;
        } else {
            printf("  no hybrid signature served here: nothing to cross\n");
            tests--;
        }
        EVP_SIGNATURE_free(any);
        ERR_clear_error();
    } else if (cms_crossed == 0) {
        /* Rows crossed but none through CMS: the C check never ran. */
        printf("  FAIL: rows crossed but none crossed through CMS "
               "(%d skipped)\n", cms_skipped);
        tests++;
        failed++;
    }
    hybrid_test_libctx_free(octx);
    hybrid_test_libctx_free(hctx);
    return 1;
}

int main(void)
{
    const char *mods = getenv("OPENSSL_MODULES");
    HYBRID_TEST_LIST peers;
    size_t k;

    if (hybrid_test_roles_list(HYBRID_TEST_EXP, &peers) == 0) {
        fprintf(stderr, "FAIL: no usable HYBRID_TEST_EXP_PEERS list\n");
        return 1;
    }
    for (k = 0; k < peers.n; k++) {
        peer = peers.name[k];
        cms_crossed = cms_skipped = 0;      /* the CMS check is per peer */
        if (!run_peer(mods))
            return 1;
    }
    printf("\nResults: %d/%d passed, %d failed, %d skipped\n", passed, tests,
           failed, skipped);
    return hybrid_test_exit(passed, failed, skipped);
}
