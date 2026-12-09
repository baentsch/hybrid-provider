/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * CMS SignedData with composite (LAMPS) signatures — the composite-family analog
 * of hybrid_cms_test.c (issue #109, the SignedData counterpart to the composite
 * ML-KEM CMS KEMRI coverage in hybrid_cms_kem_test.c, #108).
 *
 * hybrid_cms_test.c covers CMS SignedData for the *concatenation* hybrid keytype;
 * the composite keytype (RFC 10073) is a distinct
 * algorithm, and RFC 10082 is its CMS binding. For each
 * composite combo we generate a key + a self-signed certificate signed with it,
 * build a CMS SignedData over a message, then CMS_verify it — proving the
 * composite AlgorithmIdentifier and one-shot signing drive OpenSSL's CMS layer. A
 * tampered content is required to FAIL verification.
 *
 * Each combo is exercised in BOTH CMS SignerInfo modes (matching the concat
 * coverage), with no caller digest, so CMS takes the key's mandatory digest --
 * the composite's prehash PH, as RFC 10082
 * sec. 3.4 (Table 1) requires for the SignerInfo digestAlgorithm:
 *  - with signed attributes: the messageDigest attribute must be PH(content)
 *    (64 bytes for SHAKE256), and CMS signs the attributes via the streaming
 *    digest-sign path;
 *  - without signed attributes (CMS_NOATTR, `openssl cms -sign -noattr`): CMS
 *    hashes the content with PH and signs ph through EVP_PKEY_sign -- RFC 10073
 *    "External Pre-hashing". The SignerInfo signature must then also verify
 *    over the raw content through the message route, independently of CMS.
 * Another digest (SHA-256 for SHA-512 combos, else SHA-512) must be refused,
 * and a peer's SignerInfo that uses it but is otherwise valid must be rejected
 * on verification (RFC 10082 sec. 5 SHOULD), in both modes.
 *
 * The draft's own example SignedData (Appendix B) is checked against the
 * RFC 10073 x5c in composite_sig_kat_test (K9).
 *
 * The combo set is driven off the master composite_sig_table, split by tier: the
 * standardized (ML-DSA) combos use the default provider's ML-DSA (3.5+, and the
 * ML-DSA seed API the composite private encoding needs), so no peer is
 * required; the experimental combos (Falcon, MAYO, OV, SNOVA, MQOM, CROSS) need
 * a peer provider that serves them (HYBRID_TEST_EXP_PEERS, prov_util.h) and are
 * skipped without one. Each combo self-skips if its components
 * are unavailable (e.g. the standardized tier below 3.5).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/cms.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include "hybrid_asn1_compat.h"   /* hybrid_asn1_string_length */
#include "composite_sig_prov.h"
#include "cert_util.h"   /* hybrid_test_cert_set_cn */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"    /* hybrid_test_mandatory_digest/_other_digest */
#include "avail_util.h"  /* hybrid_test_skip_unavailable */

/* The two RFC 5652 sec. 5.4 SignerInfo modes. */
typedef enum { SI_SIGNED_ATTRS, SI_NOATTR } SIGNER_MODE;

/* CMS_signed_get0_data_by_OBJ(3) lastpos below -2: fail unless exactly one
 * such attribute, holding exactly one value. */
#define ATTR_EXACTLY_ONE (-3)

static int tests, passed, failed, skipped;

/* The content every SignedData here signs (detached). */
static const unsigned char payload[] = "composite CMS SignedData payload";

/* A self-signed certificate for pkey. md NULL: the key's own (one-shot or
 * mandatory) signature digest. */
static X509 *self_signed(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, const char *cn)
{
    X509 *cert = X509_new_ex(libctx, NULL);

    if (cert == NULL
            || !X509_set_version(cert, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert),
                               HYBRID_TEST_CERT_VALIDITY_SECS) == NULL
            || !X509_set_pubkey(cert, pkey)
            || !hybrid_test_cert_set_cn(cert, cn)
            || X509_sign(cert, pkey, NULL) == 0) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static int make_cert(OSSL_LIB_CTX *libctx, const char *alg,
                     EVP_PKEY **pkey_out, X509 **cert_out)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(libctx, alg, "provider=hybrid");
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int ok = 0;

    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
            || EVP_PKEY_keygen(g, &pkey) <= 0)
        goto end;                                   /* components unavailable */
    if ((cert = self_signed(libctx, pkey, "composite-cms")) == NULL)
        goto end;
    *pkey_out = pkey; pkey = NULL;
    *cert_out = cert;
    ok = 1;
end:
    EVP_PKEY_CTX_free(g);
    EVP_PKEY_free(pkey);
    return ok;
}

/*
 * Digest of content under md as CMS carries it: the full output, or 64 bytes
 * for SHAKE256 (RFC 10082 sec. 3.4).
 */
static int content_digest(OSSL_LIB_CTX *libctx, const char *md_name,
                          const unsigned char *content, size_t contentlen,
                          unsigned char *out, size_t *outlen)
{
    EVP_MD *md = EVP_MD_fetch(libctx, md_name, NULL);
    EVP_MD_CTX *mc = EVP_MD_CTX_new();
    unsigned int l = 0;
    int ok = md != NULL && mc != NULL
             && EVP_DigestInit_ex2(mc, md, NULL) > 0
             && EVP_DigestUpdate(mc, content, contentlen) > 0;

    if (ok && (EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF) != 0) {
        *outlen = COMPOSITE_SIG_XOF_PH_BYTES;
        ok = EVP_DigestFinalXOF(mc, out, *outlen) > 0;
    } else if (ok) {
        ok = EVP_DigestFinal_ex(mc, out, &l) > 0;
        *outlen = l;
    }
    EVP_MD_CTX_free(mc);
    EVP_MD_free(md);
    return ok;
}

/*
 * Decode CMS DER into a ContentInfo bound to `libctx` — matters for the -noattr
 * (content-signed) path: md-less CMS verification resolves the signature algorithm
 * BY NAME from the ContentInfo's own library context, so a libctx-less d2i cannot
 * find the composite provider. The signed-attributes path dodges this by verifying
 * through the signer certificate's public key.
 */
static CMS_ContentInfo *cms_from_der(OSSL_LIB_CTX *libctx,
                                     const unsigned char *der, long derlen)
{
    CMS_ContentInfo *cms = CMS_ContentInfo_new_ex(libctx, NULL);
    const unsigned char *p = der;

    if (cms == NULL)
        return NULL;
    if (d2i_CMS_ContentInfo(&cms, &p, derlen) == NULL) {
        CMS_ContentInfo_free(cms);
        return NULL;
    }
    return cms;
}

/* DER-encode a CMS structure into a fresh buffer. */
static int cms_to_der(CMS_ContentInfo *cms, unsigned char **der, long *derlen)
{
    BIO *b = BIO_new(BIO_s_mem());
    const unsigned char *p;
    long n;
    int ok = 0;

    if (b != NULL && i2d_CMS_bio(b, cms) > 0) {
        n = BIO_get_mem_data(b, &p);
        if (n > 0 && (*der = OPENSSL_memdup(p, n)) != NULL) {
            *derlen = n;
            ok = 1;
        }
    }
    BIO_free(b);
    return ok;
}

/* 1 iff si's signature verifies over content via one-shot message verify. */
static int signs_content(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
                         CMS_SignerInfo *si, const unsigned char *content,
                         size_t contentlen)
{
    ASN1_OCTET_STRING *sig = CMS_SignerInfo_get0_signature(si);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    int r = sig != NULL && m != NULL
        && EVP_DigestVerifyInit_ex(m, NULL, NULL, libctx, "provider=hybrid",
                                   pkey, NULL) > 0
        && EVP_DigestVerify(m, ASN1_STRING_get0_data(sig),
                            hybrid_asn1_string_length(sig), content,
                            contentlen) == 1;

    ERR_clear_error();
    EVP_MD_CTX_free(m);
    return r;
}

/*
 * Is the SignerInfo's digestAlgorithm the composite's prehash PH (the key's
 * mandatory digest), and -- with signed attributes -- is the messageDigest
 * attribute PH(content) at PH's length?
 */
static int digest_is_ph(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
                        CMS_SignerInfo *si, SIGNER_MODE mode,
                        const unsigned char *content, size_t contentlen)
{
    char ph[64] = "";
    X509_ALGOR *dig = NULL;
    unsigned char want[EVP_MAX_MD_SIZE];
    size_t wantlen;
    const ASN1_OCTET_STRING *got;

    if (!hybrid_test_mandatory_digest(pkey, ph, sizeof(ph)))
        return 0;
    CMS_SignerInfo_get0_algs(si, NULL, NULL, &dig, NULL);
    if (dig == NULL || OBJ_obj2nid(dig->algorithm) != OBJ_txt2nid(ph)
            || dig->parameter != NULL)          /* parameters MUST be absent */
        return 0;
    if (mode == SI_NOATTR)
        return 1;
    if (!content_digest(libctx, ph, content, contentlen, want, &wantlen))
        return 0;
    got = CMS_signed_get0_data_by_OBJ(si, OBJ_nid2obj(NID_pkcs9_messageDigest),
                                      ATTR_EXACTLY_ONE, V_ASN1_OCTET_STRING);
    return got != NULL && hybrid_asn1_string_length(got) == wantlen
           && memcmp(ASN1_STRING_get0_data(got), want, wantlen) == 0;
}

/*
 * A digest other than PH must be refused in both SignerInfo modes, never
 * signed (RFC 10082 sec. 3.4: digestAlgorithm MUST be PH). The
 * wrong digest is the realistic one: SHA-256 for the SHA-512 combos, else
 * SHA-512.
 */
static void check_wrong_digest(OSSL_LIB_CTX *libctx,
                               const COMPOSITE_INFO *info,
                               SIGNER_MODE mode)
{
    const char *alg = info->name;
    const char *wrong = hybrid_test_other_digest(info->prehash);
    EVP_MD *md = EVP_MD_fetch(libctx, wrong, NULL);
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    CMS_ContentInfo *cms = NULL;
    BIO *in = NULL;
    unsigned int flags = CMS_BINARY | CMS_PARTIAL | CMS_DETACHED;
    int signed_ok;

    tests++;
    printf("  %-28s CMS refuses %s (%s) ... ", alg, wrong,
           mode == SI_NOATTR ? "-noattr" : "signed attrs");
    fflush(stdout);
    if (hybrid_test_skip_unavailable(libctx, libctx, alg)) {
        skipped++; tests--;
        goto done;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if (!make_cert(libctx, alg, &pkey, &cert)) {
        printf("FAIL (key or cert)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    in = BIO_new_mem_buf(payload, sizeof(payload) - 1);
    cms = CMS_sign_ex(NULL, NULL, NULL, in, flags, libctx, NULL);
    signed_ok = cms != NULL
        && md != NULL
        && CMS_add1_signer(cms, cert, pkey, md,
                           CMS_BINARY
                               | (mode == SI_NOATTR ? CMS_NOATTR : 0)) != NULL
        && CMS_final(cms, in, NULL, flags) > 0;
    ERR_clear_error();
    if (signed_ok) {
        printf("FAIL (signed with a digest other than PH)\n");
        failed++;
    } else {
        printf("PASS\n");
        passed++;
    }
done:
    BIO_free(in);
    CMS_ContentInfo_free(cms);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    EVP_MD_free(md);
}

/* mode: 0 = with signed attributes, 1 = CMS_NOATTR (no signed attributes).
 */
static void check(OSSL_LIB_CTX *libctx, const char *alg, SIGNER_MODE mode)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    CMS_ContentInfo *cms = NULL;
    BIO *in = NULL, *good = NULL, *bad = NULL;
    X509_STORE *store = NULL;
    STACK_OF(X509) *certs = NULL;
    CMS_SignerInfo *si = NULL;
    unsigned char *der = NULL;
    long derlen = 0;
    /* Detached: the signature covers the content/digest but the content is not
     * embedded, so verification is supplied the content and a wrong one is cleanly
     * rejected (the tamper check). */
    unsigned int flags = CMS_BINARY | CMS_PARTIAL | CMS_DETACHED;
    unsigned int signer_flags = CMS_BINARY
                                | (mode == SI_NOATTR ? CMS_NOATTR : 0);

    tests++;
    printf("  %-28s CMS sign/verify (%s) ... ",
           alg, mode == SI_NOATTR ? "Table 1 digest, -noattr"
                                  : "Table 1 digest, signed attrs");
    fflush(stdout);

    if (hybrid_test_skip_unavailable(libctx, libctx, alg)) {
        skipped++; tests--;
        goto done;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if (!make_cert(libctx, alg, &pkey, &cert)) {
        printf("FAIL (key or cert)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }

    /* Sign with no caller digest: CMS takes the key's mandatory digest, the
     * composite's prehash PH (RFC 10082 sec. 3.4, Table 1). The
     * propq is left NULL, not "provider=hybrid": CMS applies it to every fetch,
     * including the generic digest, which the composite provider does not
     * implement. The signature is bound to the composite key via `pkey`, so
     * it stays composite regardless. */
    in = BIO_new_mem_buf(payload, sizeof(payload) - 1);
    cms = CMS_sign_ex(NULL, NULL, NULL, in, flags, libctx, NULL);
    if (cms == NULL
            || (si = CMS_add1_signer(cms, cert, pkey, NULL,
                                     signer_flags)) == NULL
            || CMS_final(cms, in, NULL, flags) <= 0)
        goto fail;
    /* digestAlgorithm MUST be PH; with signed attributes the messageDigest
     * attribute MUST be PH(content), 64 bytes for SHAKE256 (secs. 3.3, 3.4). */
    /* -noattr: the SignerInfo signature is Composite-Sign over the content
     * itself (sec. 3.3), however CMS computed it (here via external prehash).
     * Check it through the message route, not through CMS. */
    if (mode == SI_NOATTR && !signs_content(libctx, pkey, si, payload,
                                 sizeof(payload) - 1)) {
        printf("FAIL (-noattr signature does not verify over the content)\n");
        failed++;
        goto done;
    }
    if (!digest_is_ph(libctx, pkey, si, mode, payload, sizeof(payload) - 1)) {
        printf("FAIL (digestAlgorithm / messageDigest is not the Table 1 "
               "digest)\n");
        failed++;
        goto done;
    }
    /* Round-trip through DER (exercises the CMS encode/decode path too). */
    if (!cms_to_der(cms, &der, &derlen))
        goto fail;

    /* Trust the self-signed signer cert. */
    store = X509_STORE_new();
    certs = sk_X509_new_null();
    if (store == NULL || certs == NULL
            || X509_STORE_add_cert(store, cert) <= 0
            || !sk_X509_push(certs, cert))
        goto fail;
    X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);

    /* Verify against the correct detached content -> must succeed. */
    CMS_ContentInfo_free(cms);
    cms = cms_from_der(libctx, der, derlen);
    good = BIO_new_mem_buf(payload, sizeof(payload) - 1);
    if (cms == NULL || good == NULL
            || CMS_verify(cms, certs, store, good, NULL, CMS_BINARY) <= 0)
        goto fail;

    /* Tamper: verify the same signature against different content -> must fail
     * (messageDigest mismatch, or content-signature mismatch under -noattr). */
    CMS_ContentInfo_free(cms);
    cms = cms_from_der(libctx, der, derlen);
    bad = BIO_new_mem_buf("different payload!!!", 19);
    if (cms == NULL || bad == NULL)
        goto fail;
    if (CMS_verify(cms, certs, store, bad, NULL, CMS_BINARY) > 0) {
        printf("FAIL (tampered content verified)\n");
        failed++;
        goto done;
    }
    ERR_clear_error();

    printf("PASS\n");
    passed++;
    goto done;
fail:
    printf("FAIL\n");
    ERR_print_errors_fp(stdout);
    failed++;
done:
    BIO_free(in);
    BIO_free(good);
    BIO_free(bad);
    OPENSSL_free(der);
    sk_X509_free(certs);
    X509_STORE_free(store);
    CMS_ContentInfo_free(cms);
    EVP_PKEY_free(pkey);
    X509_free(cert);
}

/*
 * RFC 10082 sec. 5: a SignerInfo whose digestAlgorithm is not the composite's
 * prehash PH SHOULD be rejected (a verifier MAY instead verify with PH). We
 * never produce one (check_wrong_digest), so it is built here the way a
 * non-conforming peer would: digestAlgorithm is the other digest, and the rest
 * is consistent with it -- the messageDigest attribute is that digest of the
 * content, and the signature is a valid composite signature over what CMS signs
 * (the DER signed attributes, or with -noattr the content). A verifier that
 * used PH would accept it.
 *
 * Detached content is hashed only with the digests in the SignedData's
 * digestAlgorithms set, which has no public setter, so an ordinary ECDSA
 * co-signer using the other digest puts it there, as in any two-signer
 * message. The same construction with PH must verify, so a rejection is down
 * to the digest alone. With signed attributes the rejection is the provider's
 * own digest check (composite_sig_check_digest); with -noattr, OpenSSL hands
 * the provider the content's hash under the other digest, so the check guards
 * that route (a CMS layer verifying the content directly would accept).
 */
typedef struct {
    EVP_PKEY *pkey;
    X509 *cert;
} COSIGNER;

/* Re-sign si's signed attributes with pkey, over their DER encoding as CMS
 * verifies it (RFC 5652 sec. 5.4: an explicit, DER-sorted SET OF). */
static int resign_attrs(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
                        CMS_SignerInfo *si)
{
    ASN1_SEQUENCE_ANY *set = sk_ASN1_TYPE_new_null();
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char *der = NULL, *sig = NULL;
    size_t siglen = 0;
    int derlen, i, ok = 0;

    if (set == NULL || m == NULL)
        goto end;
    for (i = 0; i < CMS_signed_get_attr_count(si); i++) {
        unsigned char *a = NULL;
        int alen = i2d_X509_ATTRIBUTE(CMS_signed_get_attr(si, i), &a);
        ASN1_STRING *s = ASN1_STRING_type_new(V_ASN1_SEQUENCE);
        ASN1_TYPE *t = ASN1_TYPE_new();
        int pushed = alen > 0 && s != NULL && t != NULL
                     && hybrid_asn1_octet_set(s, a, (size_t)alen);

        OPENSSL_free(a);
        if (pushed) {
            ASN1_TYPE_set(t, V_ASN1_SEQUENCE, s);       /* t owns s now */
            s = NULL;
            pushed = sk_ASN1_TYPE_push(set, t) > 0;
        }
        if (!pushed) {
            ASN1_STRING_free(s);
            ASN1_TYPE_free(t);
            goto end;
        }
    }
    if ((derlen = i2d_ASN1_SET_ANY(set, &der)) <= 0
            || EVP_DigestSignInit_ex(m, NULL, NULL, libctx, "provider=hybrid",
                                     pkey, NULL) <= 0
            || EVP_DigestSign(m, NULL, &siglen, der, (size_t)derlen) <= 0
            || (sig = OPENSSL_malloc(siglen)) == NULL
            || EVP_DigestSign(m, sig, &siglen, der, (size_t)derlen) <= 0)
        goto end;
    ok = hybrid_asn1_octet_set(CMS_SignerInfo_get0_signature(si), sig, siglen);
end:
    sk_ASN1_TYPE_pop_free(set, ASN1_TYPE_free);
    OPENSSL_free(der);
    OPENSSL_free(sig);
    EVP_MD_CTX_free(m);
    return ok;
}

/* The SignerInfo of cms whose signer is cert, or NULL. */
static CMS_SignerInfo *signer_of(CMS_ContentInfo *cms, X509 *cert)
{
    STACK_OF(CMS_SignerInfo) *sis = CMS_get0_SignerInfos(cms);
    int i;

    for (i = 0; i < sk_CMS_SignerInfo_num(sis); i++)
        if (CMS_SignerInfo_cert_cmp(sk_CMS_SignerInfo_value(sis, i), cert) == 0)
            return sk_CMS_SignerInfo_value(sis, i);
    return NULL;
}

/*
 * A detached SignedData over content, signed by pkey (with PH) and by the
 * co-signer (with co_md), then received (a DER round trip) and the composite
 * SignerInfo rewritten for digest md_name as described above; returned as DER.
 */
static int build_peer_signerinfo(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey,
                                 X509 *cert, const COSIGNER *co,
                                 const char *co_md, const char *md_name,
                                 SIGNER_MODE mode,
                                 const unsigned char *content,
                                 size_t contentlen, unsigned char **der,
                                 long *derlen)
{
    unsigned int flags = CMS_BINARY | CMS_PARTIAL | CMS_DETACHED;
    unsigned int signer_flags = CMS_BINARY
                                | (mode == SI_NOATTR ? CMS_NOATTR : 0);
    EVP_MD *md = EVP_MD_fetch(libctx, md_name, NULL);
    EVP_MD *cmd = EVP_MD_fetch(libctx, co_md, NULL);
    BIO *in = BIO_new_mem_buf(content, (int)contentlen);
    CMS_ContentInfo *cms = NULL;
    CMS_SignerInfo *si;
    X509_ALGOR *dig = NULL;
    unsigned char *d = NULL;
    long dlen = 0;
    unsigned char mval[EVP_MAX_MD_SIZE];
    size_t mlen = 0;
    int loc, ok = 0;

    if (md == NULL || cmd == NULL || in == NULL
            || (cms = CMS_sign_ex(NULL, NULL, NULL, in, flags, libctx,
                                  NULL)) == NULL
            || CMS_add1_signer(cms, cert, pkey, NULL, signer_flags) == NULL
            || CMS_add1_signer(cms, co->cert, co->pkey, cmd,
                               signer_flags) == NULL
            || CMS_final(cms, in, NULL, flags) <= 0
            || !cms_to_der(cms, &d, &dlen))
        goto end;
    CMS_ContentInfo_free(cms);
    if ((cms = cms_from_der(libctx, d, dlen)) == NULL
            || (si = signer_of(cms, cert)) == NULL)
        goto end;
    CMS_SignerInfo_get0_algs(si, NULL, NULL, &dig, NULL);
    /* Parameters absent, as sec. 3.4 requires (X509_ALGOR_set_md returns
     * void before 4.0, so set the OID directly). */
    if (dig == NULL || !X509_ALGOR_set0(dig, OBJ_nid2obj(EVP_MD_get_type(md)),
                                        V_ASN1_UNDEF, NULL))
        goto end;
    if (mode == SI_SIGNED_ATTRS) {
        loc = CMS_signed_get_attr_by_NID(si, NID_pkcs9_messageDigest, -1);
        if (loc < 0 || !content_digest(libctx, md_name, content, contentlen,
                                       mval, &mlen))
            goto end;
        X509_ATTRIBUTE_free(CMS_signed_delete_attr(si, loc));
        if (!CMS_signed_add1_attr_by_NID(si, NID_pkcs9_messageDigest,
                                         V_ASN1_OCTET_STRING, mval, (int)mlen)
                || !resign_attrs(libctx, pkey, si))
            goto end;
    }
    /* -noattr: the signature is over the content itself, still valid. */
    ok = cms_to_der(cms, der, derlen);
end:
    OPENSSL_free(d);
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    EVP_MD_free(cmd);
    EVP_MD_free(md);
    return ok;
}

/*
 * CMS_verify of a peer's SignedData. 1 verified, 0 rejected, -1 could not be
 * checked -- including a composite digestAlgorithm other than md_name, so a
 * rewrite that did not take is never mistaken for a rejection.
 */
static int verify_peer_message(OSSL_LIB_CTX *libctx,
                               const unsigned char *der, long derlen,
                               X509 *cert, const COSIGNER *co,
                               const char *md_name,
                               const unsigned char *content,
                               size_t contentlen)
{
    CMS_ContentInfo *cms = cms_from_der(libctx, der, derlen);
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *certs = sk_X509_new_null();
    BIO *data = BIO_new_mem_buf(content, (int)contentlen);
    CMS_SignerInfo *si = cms == NULL ? NULL : signer_of(cms, cert);
    X509_ALGOR *dig = NULL;
    int r = -1;

    if (si != NULL)
        CMS_SignerInfo_get0_algs(si, NULL, NULL, &dig, NULL);
    if (dig == NULL || OBJ_obj2nid(dig->algorithm) != OBJ_txt2nid(md_name)
            || store == NULL || certs == NULL || data == NULL
            || X509_STORE_add_cert(store, cert) <= 0
            || X509_STORE_add_cert(store, co->cert) <= 0
            || !sk_X509_push(certs, cert) || !sk_X509_push(certs, co->cert))
        goto end;
    X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);
    r = CMS_verify(cms, certs, store, data, NULL, CMS_BINARY) > 0;
end:
    BIO_free(data);
    sk_X509_free(certs);
    X509_STORE_free(store);
    CMS_ContentInfo_free(cms);
    return r;
}

/* One mode of check_mismatched_digest; prints the verdict. */
static void mismatched_one(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, X509 *cert,
                           const COSIGNER *co, const char *ph,
                           const char *wrong, SIGNER_MODE mode)
{
    const size_t contentlen = sizeof(payload) - 1;
    unsigned char *der = NULL;
    long derlen = 0;
    int r;

    /* Control: the same construction with PH verifies. */
    if (!build_peer_signerinfo(libctx, pkey, cert, co, wrong, ph, mode,
                               payload, contentlen, &der, &derlen)
            || verify_peer_message(libctx, der, derlen, cert, co, ph,
                                   payload, contentlen) != 1) {
        printf("FAIL (control: the construction with %s does not verify)\n",
               ph);
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    OPENSSL_free(der);
    der = NULL;
    if (!build_peer_signerinfo(libctx, pkey, cert, co, wrong, wrong, mode,
                               payload, contentlen, &der, &derlen)) {
        printf("FAIL (could not build the %s SignerInfo)\n", wrong);
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    r = verify_peer_message(libctx, der, derlen, cert, co, wrong, payload,
                            contentlen);
    if (r == 0) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", r > 0 ? "verified" : "could not be checked");
        failed++;
    }
done:
    ERR_clear_error();
    OPENSSL_free(der);
}

/* Both SignerInfo modes, one key (composite keygen dominates the run time). */
static void check_mismatched_digest(OSSL_LIB_CTX *libctx,
                                    const COMPOSITE_INFO *info,
                                    const COSIGNER *co)
{
    static const SIGNER_MODE modes[] = { SI_SIGNED_ATTRS, SI_NOATTR };
    const char *wrong = hybrid_test_other_digest(info->prehash);
    char ph[64] = "";
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int have_key = -1;          /* -1 not tried, 0 failed, 1 ready */
    size_t m;

    for (m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
        tests++;
        printf("  %-28s CMS rejects a peer's %s SignerInfo (%s) ... ",
               info->name, wrong,
               modes[m] == SI_NOATTR ? "-noattr" : "signed attrs");
        fflush(stdout);
        if (hybrid_test_skip_unavailable(libctx, libctx, info->name)) {
            skipped++; tests--;
            continue;
        }
        /* Prerequisites probed above: a keygen failure is a FAIL. */
        if (have_key < 0)
            have_key = make_cert(libctx, info->name, &pkey, &cert)
                       && hybrid_test_mandatory_digest(pkey, ph, sizeof(ph));
        if (!have_key) {
            printf("FAIL (key or cert)\n");
            ERR_print_errors_fp(stdout);
            ERR_clear_error();
            failed++;
            continue;
        }
        mismatched_one(libctx, pkey, cert, co, ph, wrong, modes[m]);
    }
    EVP_PKEY_free(pkey);
    X509_free(cert);
}

/*
 * Direct round-trip of the composite provider's message-signature API (issue
 * #109): streaming sign_message init/update/final, then verify_message init/update
 * (signature delivered via OSSL_SIGNATURE_PARAM_SIGNATURE)/final, plus a tamper
 * check. This is the machinery OpenSSL's md-less CMS content-signing drives, and it
 * exercises the provider's new entry points regardless of whether the base
 * library's CMS layer is new enough to use them (so it gives real coverage on
 * 3.5.x too). 3.4+ only, so compiled out where the API does not exist.
 */
#ifdef OSSL_SIGNATURE_PARAM_SIGNATURE
static void check_message_api(OSSL_LIB_CTX *libctx, const char *alg)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(libctx, alg, "provider=hybrid");
    EVP_PKEY *pkey = NULL;
    EVP_SIGNATURE *sig = NULL;
    EVP_PKEY_CTX *sc = NULL, *vc = NULL, *vc2 = NULL;
    unsigned char *sbuf = NULL;
    size_t slen = 0;
    const unsigned char msg[] = "composite message-signature streaming round-trip";
    const unsigned char bad[] = "Composite message-signature streaming round-trip";
    const size_t half = 20;
    OSSL_PARAM vp[2];

    tests++;
    printf("  %-28s message-API sign/verify (stream) ... ", alg);
    fflush(stdout);

    if (hybrid_test_skip_unavailable(libctx, libctx, alg)) {
        skipped++; tests--;
        goto done;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
            || EVP_PKEY_keygen(g, &pkey) <= 0) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }

    /* streaming sign: size query, then the real signature */
    sig = EVP_SIGNATURE_fetch(libctx, alg, "provider=hybrid");
    sc = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
    if (sig == NULL || sc == NULL
            || EVP_PKEY_sign_message_init(sc, sig, NULL) <= 0
            || EVP_PKEY_sign_message_update(sc, msg, half) <= 0
            || EVP_PKEY_sign_message_update(sc, msg + half,
                                            sizeof(msg) - 1 - half) <= 0
            || EVP_PKEY_sign_message_final(sc, NULL, &slen) <= 0
            || (sbuf = OPENSSL_malloc(slen)) == NULL
            || EVP_PKEY_sign_message_final(sc, sbuf, &slen) <= 0)
        goto fail;

    /* streaming verify: signature supplied via ctx-param */
    vp[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_SIGNATURE,
                                              sbuf, slen);
    vp[1] = OSSL_PARAM_construct_end();
    vc = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
    if (vc == NULL
            || EVP_PKEY_verify_message_init(vc, sig, NULL) <= 0
            || EVP_PKEY_CTX_set_params(vc, vp) <= 0
            || EVP_PKEY_verify_message_update(vc, msg, half) <= 0
            || EVP_PKEY_verify_message_update(vc, msg + half,
                                              sizeof(msg) - 1 - half) <= 0
            || EVP_PKEY_verify_message_final(vc) <= 0)
        goto fail;

    /* tamper: same signature, altered message -> must FAIL */
    vc2 = EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
    if (vc2 == NULL
            || EVP_PKEY_verify_message_init(vc2, sig, NULL) <= 0
            || EVP_PKEY_CTX_set_params(vc2, vp) <= 0
            || EVP_PKEY_verify_message_update(vc2, bad, sizeof(bad) - 1) <= 0)
        goto fail;
    if (EVP_PKEY_verify_message_final(vc2) > 0) {
        printf("FAIL (tampered message verified)\n");
        failed++;
        goto done;
    }
    ERR_clear_error();

    printf("PASS\n");
    passed++;
    goto done;
fail:
    printf("FAIL\n");
    ERR_print_errors_fp(stdout);
    failed++;
done:
    OPENSSL_free(sbuf);
    EVP_PKEY_CTX_free(sc);
    EVP_PKEY_CTX_free(vc);
    EVP_PKEY_CTX_free(vc2);
    EVP_SIGNATURE_free(sig);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(g);
}
#endif /* OSSL_SIGNATURE_PARAM_SIGNATURE */

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    COSIGNER co = { NULL, NULL };
    int have_peers;
    size_t i;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    hybrid_test_roles_load(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD);
    have_peers = hybrid_test_roles_load(ctx, HYBRID_TEST_EXP) > 0;
    ERR_clear_error();
    if ((co.pkey = EVP_PKEY_Q_keygen(ctx, NULL, "EC", "P-256")) == NULL
            || (co.cert = self_signed(ctx, co.pkey, "cms-cosigner")) == NULL) {
        fprintf(stderr, "failed to make the ECDSA co-signer\n");
        ERR_print_errors_fp(stderr);
        EVP_PKEY_free(co.pkey);
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("composite signatures in CMS SignedData\n");
    printf("=======================================\n");
    /* Drive the whole composite inventory from the master table. The role
     * providers are loaded as component sources (prov_util.h): standardized
     * (ML-DSA) combos take ML-DSA from a standardized-PQ provider, experimental
     * ones need an experimental peer that serves them and are skipped without
     * one. Each combo additionally self-skips if its components are unavailable
     * (e.g. the standardized tier below 3.5). */
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_INFO *info = &composite_sig_table[i];

        if (info->tier == COMPOSITE_TIER_STANDARD || have_peers) {
            check(ctx, info->name, SI_SIGNED_ATTRS);
            check(ctx, info->name, SI_NOATTR);
            check_wrong_digest(ctx, info, SI_SIGNED_ATTRS);
            check_wrong_digest(ctx, info, SI_NOATTR);
            check_mismatched_digest(ctx, info, &co);
#ifdef OSSL_SIGNATURE_PARAM_SIGNATURE
            check_message_api(ctx, info->name);            /* issue #109 API */
#endif
        }
    }
    if (!have_peers)
        printf("  (no peer provider loaded -- skipping experimental composite "
               "combos)\n");

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    X509_free(co.cert);
    EVP_PKEY_free(co.pkey);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
