/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Decoder robustness against real-world and hostile inputs. The existing
 * encode tests only exercise well-formed round-trips. This adds:
 *
 *   1. Multi-object PEM, target key NOT first: a leading unrelated PEM object (an
 *      EC "PUBLIC KEY" block) precedes our hybrid PKCS#8. Decoding via the GENERIC
 *      PEM_read_bio_PrivateKey_ex() (not a type-specific call) must skip the
 *      leading object and return OUR key -- this also proves the decoder is
 *      registered for generic private-key decode, not only via a pinned decoder.
 *
 *   2. Malformed / truncated / garbage DER on the SPKI path must fail cleanly
 *      (no key produced) and never crash -- run under ASan on the sanitize leg,
 *      so a bad-length read or over-read is caught.
 *
 *   3. A structurally valid PKCS#8 whose *inner* hybrid blob is malformed must
 *      fail cleanly in the slot-symmetric private loader
 *      (hybrid_key_load_prv_blob_sig). DER truncation (case 2) fails at the
 *      ASN.1 layer and never reaches that code, so this crafts the inner blob
 *      directly to hit the UINT32 slot-1 length bound and the per-slot size
 *      checks (empty slot 1, empty slot 2, garbage components).
 *
 *   4. A structurally valid SPKI carrying one of OUR OIDs but a malformed public
 *      key (empty, shorter than the length prefix, prefix past the end, garbage
 *      components) must fail cleanly in the OID-routed loaders -- for every
 *      OID-bearing row of every family (hybrid sig/KEM, composite sig/KEM).
 *      The PKCS#8 cases of (3) are likewise driven for every family's OIDs.
 *
 *   5. Input over the decoder size cap (HYBRID_MAX_KEY_DER) is refused, and a
 *      well-formed SPKI with a FOREIGN OID is declined (not ours, no key).
 *      The cap is exact: a genuine PKCS#8 padded to HYBRID_MAX_KEY_DER bytes
 *      decodes (bytes after the first object are ignored, as OpenSSL's own
 *      decoders ignore them), padded one byte further it does not. Over the
 *      cap our decoders decline rather than fail, so a genuine EC PKCS#8
 *      padded past the cap still decodes through the default provider.
 *
 *   6. A genuine key whose DER-encoded classical component is swapped for a
 *      well-formed key of the wrong curve, RSA size or key type, or followed by
 *      one trailing byte inside its slot, is refused (type pinning).
 *
 *   7. Hybrid families: a genuine private key whose inner OCTET STRING (the
 *      private blob) is followed by one byte inside the privateKey octets is
 *      refused; without that byte it decodes (control). Once per family: the
 *      check sits in the shared PKCS#8 path, before any per-row handling.
 *
 *   8. Composite families: an EC component public point that is not
 *      uncompressed (compressed, or hybrid form) is refused by the SPKI
 *      decoder and by raw import, as both composite specs require.
 *
 *   9. Decoders called directly, first in the chain (see check_direct): a
 *      decoded key the core does not load is freed (under LSan), and a row
 *      this instance withdrew is declined, not decoded.
 *
 * All families share one SPKI parser (hybrid_spki_parse) and one read-all/OID
 * routing path; the composite families are additionally iterated when built
 * (-DHYBRID_COMPOSITE).
 *
 * Driven through the public OSSL_ENCODER / OSSL_DECODER / PEM APIs by name,
 * except case 9, which calls the provider's decoders directly. Cases 2-8 decode in a context where ours are the only decoders for our OIDs
 * (dctx, from make_dec_ctx), so a refusal is our decoders' on every OpenSSL
 * version.
 */
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/ec.h>     /* POINT_CONVERSION_* (case 8) */
#include "hybrid_prov.h"
#include "hybrid_asn1_compat.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "tmp_util.h"    /* hybrid_test_tmpfile */
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
#endif
#include "avail_util.h"  /* hybrid_test_skip_unavailable */

/* The provider under test. */
#define OUR_PROVIDER "hybrid"

static int tests, passed, failed, skipped;

static EVP_PKEY *keygen(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(ctx, alg, "provider=" OUR_PROVIDER);
    EVP_PKEY *k = NULL;

    if (g != NULL && EVP_PKEY_keygen_init(g) > 0)
        EVP_PKEY_keygen(g, &k);
    EVP_PKEY_CTX_free(g);
    return k;
}

/* Encode `selection` of `pk` to a text/DER blob via provider `prop`. */
static unsigned char *encode(EVP_PKEY *pk, int selection, const char *outtype,
                             const char *structure, const char *prop, size_t *len)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(pk, selection, outtype,
                                                        structure, prop);
    unsigned char *out = NULL;

    if (e == NULL || OSSL_ENCODER_CTX_get_num_encoders(e) == 0
            || OSSL_ENCODER_to_data(e, &out, len) <= 0) {
        OPENSSL_free(out);
        out = NULL;
    }
    OSSL_ENCODER_CTX_free(e);
    return out;
}


/*
 * A context for the decode checks: default + our provider only. When peers
 * are present, our provider loads them, with default, in its private
 * component context. Before OpenSSL 3.5 the decoder ctx ignores the property
 * query, so in a context that also holds a peer its decoders compete with
 * ours and may take a key first, before ours ever see it: a refusal there
 * proves nothing.
 */
static OSSL_LIB_CTX *make_dec_ctx(const char *mods, int with_peers)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    FILE *f;

    if (libctx == NULL)
        return NULL;
    f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_decode_neg");
    if (f == NULL) {
        OSSL_LIB_CTX_free(libctx);
        return NULL;
    }
    fprintf(f, "openssl_conf = c\n[c]\nproviders = p\n"
               "[p]\ndefault = d\n" OUR_PROVIDER " = h\n"
               "[d]\nactivate = 1\n"
               "[h]\nactivate = 1\n");
    if (with_peers) {
        char peers[HYBRID_TEST_COMPONENT_LIST_MAX];

        fprintf(f, "component-providers = %s\n",
                hybrid_test_component_providers(peers, sizeof(peers)));
    }
    if (with_peers && mods != NULL)
        fprintf(f, "component-path = %s\n", mods);
    fclose(f);
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(libctx, mods);
    if (!OSSL_LIB_CTX_load_config(libctx, cnf)
            || !OSSL_PROVIDER_available(libctx, OUR_PROVIDER)) {
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
    }
    remove(cnf);
    return libctx;
}

/*
 * Decode a SubjectPublicKeyInfo (pub) or PrivateKeyInfo DER blob in dctx
 * (make_dec_ctx): NULL unless our provider produced the key.
 */
static EVP_PKEY *decode_der(OSSL_LIB_CTX *dctx, int pub,
                            const unsigned char *der, size_t derlen)
{
    EVP_PKEY *pk = NULL;
    OSSL_DECODER_CTX *d = OSSL_DECODER_CTX_new_for_pkey(
        &pk, "DER", pub ? "SubjectPublicKeyInfo" : "PrivateKeyInfo", NULL,
        pub ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR, dctx,
        "provider=" OUR_PROVIDER);
    const unsigned char *p = der;
    size_t l = derlen;

    if (d == NULL || OSSL_DECODER_from_data(d, &p, &l) <= 0
            || strcmp(OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(pk)),
                      OUR_PROVIDER) != 0) {
        EVP_PKEY_free(pk);
        pk = NULL;
    }
    OSSL_DECODER_CTX_free(d);
    return pk;
}

/* Wrap `inner` (innerlen bytes) as the privateKey OCTET STRING of a well-formed
 * PKCS#8 with algorithm `oidstr` -- i.e. a structurally valid PKCS#8 whose inner
 * hybrid blob we control. DER truncation alone fails at the ASN.1 layer and never
 * reaches hybrid_key_load_prv_blob_sig; this routes by OID and drives that
 * slot-symmetric loader directly. Returns i2d DER (caller OPENSSL_free). */
static unsigned char *make_p8_wrap(const char *oidstr, int octet_wrap,
                                   const unsigned char *inner, size_t innerlen,
                                   size_t *outlen)
{
    ASN1_OBJECT *oid = OBJ_txt2obj(oidstr, 1);
    ASN1_OCTET_STRING *oct = ASN1_OCTET_STRING_new();
    PKCS8_PRIV_KEY_INFO *p8 = PKCS8_PRIV_KEY_INFO_new();
    unsigned char *innder = NULL, *der = NULL;
    int innderlen, derlen;

    if (oid == NULL || oct == NULL || p8 == NULL)
        goto err;
    if (octet_wrap) {
        if (!hybrid_asn1_octet_set(oct, inner, innerlen)
                || (innderlen = i2d_ASN1_OCTET_STRING(oct, &innder)) < 0)
            goto err;
    } else if ((innder = OPENSSL_memdup(inner, innerlen)) == NULL) {
        goto err;
    } else {
        innderlen = (int)innerlen;
    }
    if (!PKCS8_pkey_set0(p8, oid, 0, V_ASN1_UNDEF, NULL, innder, innderlen))
        goto err;
    oid = NULL; innder = NULL;           /* ownership transferred to p8 */
    if ((derlen = i2d_PKCS8_PRIV_KEY_INFO(p8, &der)) < 0)
        goto err;
    *outlen = (size_t)derlen;
    ASN1_OCTET_STRING_free(oct);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return der;
err:
    ASN1_OBJECT_free(oid);
    OPENSSL_free(innder);
    ASN1_OCTET_STRING_free(oct);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return NULL;
}

/* The hybrid families' layout: the blob in an inner OCTET STRING. */
static unsigned char *make_p8(const char *oidstr, const unsigned char *inner,
                              size_t innerlen, size_t *outlen)
{
    return make_p8_wrap(oidstr, 1, inner, innerlen, outlen);
}

/* Feed one crafted-inner PKCS#8 to the private decoder; pass iff it fails cleanly
 * (no key, no crash -- the crash being the point under ASan). */
static int reject_p8(OSSL_LIB_CTX *dctx, const char *oid, const char *what,
                     const unsigned char *inner, size_t innerlen)
{
    unsigned char *der = NULL;
    size_t derlen = 0;
    EVP_PKEY *got = NULL;
    int ok;

    if ((der = make_p8(oid, inner, innerlen, &derlen)) == NULL) {
        printf("FAIL: could not build PKCS#8 (%s)\n", what);
        ERR_print_errors_fp(stdout);
        return 0;
    }
    got = decode_der(dctx, 0, der, derlen);
    ERR_clear_error();
    ok = (got == NULL);
    if (!ok)
        printf("FAIL: %s decoded to a key\n", what);
    EVP_PKEY_free(got);
    OPENSSL_free(der);
    return ok;
}

/* Structurally valid PKCS#8 carrying a malformed inner hybrid blob must
 * fail cleanly in the slot-symmetric private loader. Targets the UINT32 slot-1
 * length prefix (clen) bound and the per-slot size checks in load_prv_bykind. */
static void check_malformed_p8(OSSL_LIB_CTX *dctx, const char *oid)
{
    /* UINT32(clen) big-endian prefix helper. */
    unsigned char blob[96];
    int all = 1;

    printf("  %-28s malformed PKCS#8 inner -> clean fail ... ", oid);
    fflush(stdout);
    tests++;

    /* (a) clen = 0xFFFFFFFF with a short body: 4 + clen overflows octlen, so the
     * common slot-1 bound must reject before any slot read. */
    memset(blob, 0xAB, sizeof(blob));
    blob[0] = blob[1] = blob[2] = blob[3] = 0xFF;
    all &= reject_p8(dctx, oid, "clen=0xFFFFFFFF", blob, 32);

    /* (b) clen = 0: slot 1 is empty. A PQ slot-1 component (len < the classical
     * component's prv size) and a classical slot-1 (d2i over 0 bytes) both reject. */
    memset(blob, 0xAB, sizeof(blob));
    blob[0] = blob[1] = blob[2] = blob[3] = 0x00;
    all &= reject_p8(dctx, oid, "clen=0 (empty slot1)", blob, 32);

    /* (c) clen = octlen-4: slot 2 is empty. Neither a PQ nor a classical slot-2
     * component reconstructs from zero bytes. */
    memset(blob, 0xAB, sizeof(blob));
    blob[0] = 0x00; blob[1] = 0x00; blob[2] = 0x00; blob[3] = 28;   /* 4 + 28 = 32 */
    all &= reject_p8(dctx, oid, "clen=octlen-4 (empty slot2)", blob, 32);

    /* (d) internally consistent lengths, pure-garbage content of a plausible size:
     * routes to the component loaders, which must reject the junk key material. */
    memset(blob, 0xAB, sizeof(blob));
    blob[0] = 0x00; blob[1] = 0x00; blob[2] = 0x00; blob[3] = 48;   /* slot1 = 48 */
    all &= reject_p8(dctx, oid, "garbage components", blob, sizeof(blob));

    if (all) {
        printf("PASS (no key, no crash)\n");
        passed++;
    } else {
        failed++;
    }
}

/* A SubjectPublicKeyInfo with algorithm `oidstr` (absent parameters) and the
 * given public-key bits, as i2d DER (caller OPENSSL_free) -- built without any
 * key decode, so the bits can be anything. */
static unsigned char *make_spki(const char *oidstr, const unsigned char *pub,
                                size_t publen, size_t *outlen)
{
    ASN1_OBJECT *oid = OBJ_txt2obj(oidstr, 1);
    X509_PUBKEY *xp = X509_PUBKEY_new();
    unsigned char *bits = OPENSSL_malloc(publen > 0 ? publen : 1), *der = NULL;
    int derlen;

    if (oid == NULL || xp == NULL || bits == NULL)
        goto err;
    memcpy(bits, pub, publen);
    if (!X509_PUBKEY_set0_param(xp, oid, V_ASN1_UNDEF, NULL, bits, (int)publen))
        goto err;
    oid = NULL; bits = NULL;             /* ownership transferred to xp */
    if ((derlen = i2d_X509_PUBKEY(xp, &der)) < 0)
        goto err;
    *outlen = (size_t)derlen;
    X509_PUBKEY_free(xp);
    return der;
err:
    ASN1_OBJECT_free(oid);
    OPENSSL_free(bits);
    X509_PUBKEY_free(xp);
    return NULL;
}

/* Feed one crafted SPKI to the public decoder; pass iff it fails cleanly. */
static int reject_spki(OSSL_LIB_CTX *dctx, const char *oid, const char *what,
                       const unsigned char *pub, size_t publen)
{
    unsigned char *der;
    size_t derlen = 0;
    EVP_PKEY *got;
    int ok;

    if ((der = make_spki(oid, pub, publen, &derlen)) == NULL) {
        printf("FAIL: could not build SPKI (%s)\n", what);
        ERR_print_errors_fp(stdout);
        return 0;
    }
    got = decode_der(dctx, 1, der, derlen);
    ERR_clear_error();
    ok = (got == NULL);
    if (!ok)
        printf("FAIL: %s decoded to a key\n", what);
    EVP_PKEY_free(got);
    OPENSSL_free(der);
    return ok;
}

/* Structurally valid SPKI, one of our OIDs, malformed public-key bits. The
 * cases target the hybrid UINT32(len1) prefix bounds and the component loaders;
 * for the composite layouts (fixed-length PQ part first) they are simply too
 * short / garbage, hitting the split-length bound and the loaders. */
static void check_malformed_spki_oid(OSSL_LIB_CTX *dctx, const char *oid)
{
    unsigned char blob[64];
    int all = 1;

    printf("  %-28s malformed SPKI bits -> clean fail ... ", oid);
    fflush(stdout);
    tests++;

    memset(blob, 0xAB, sizeof(blob));
    all &= reject_spki(dctx, oid, "empty public key", blob, 0);
    all &= reject_spki(dctx, oid, "public key shorter than the prefix",
                       blob, 3);
    blob[0] = blob[1] = blob[2] = blob[3] = 0xFF;
    all &= reject_spki(dctx, oid, "len1=0xFFFFFFFF", blob, 32);
    blob[0] = blob[1] = blob[2] = 0x00; blob[3] = 8;   /* consistent split */
    all &= reject_spki(dctx, oid, "garbage components", blob, sizeof(blob));

    if (all) {
        printf("PASS (no key, no crash)\n");
        passed++;
    } else {
        failed++;
    }
}

/* Input past the decoder size cap must be refused, and the cap must be exact.
 * A genuine PKCS#8 (of the first signature row available here) is padded
 * with zero bytes: HYBRID_MAX_KEY_DER bytes in all still decode, one byte
 * more and the cap refuses the read (before the cap fix, reads ran to twice
 * the cap). Garbage of that size on the SPKI path yields no key either. */
static void check_oversize(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx)
{
    const size_t n = (size_t)HYBRID_MAX_KEY_DER + 1;
    unsigned char *big = NULL, *p8 = NULL;
    size_t p8len = 0, i;
    EVP_PKEY *k = NULL, *at = NULL, *past = NULL, *spki = NULL;

    printf("  %-28s decoder cap is exact ... ", "oversize");
    fflush(stdout);
    tests++;
    /* The first signature row with an OID that is available here (probed);
     * keygen and PKCS#8 encoding of an available row must then succeed. */
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (hybrid_sig_table[i].oid != NULL
                && hybrid_test_unavailable(ctx, ctx,
                                           hybrid_sig_table[i].hybrid_name) == NULL)
            break;
    if (i == HYBRID_SIG_ALG_COUNT) {
        printf("SKIP (no signature row with an OID is available here)\n");
        skipped++; tests--;
        goto end;
    }
    if ((k = keygen(ctx, hybrid_sig_table[i].hybrid_name)) == NULL
            || (p8 = encode(k, EVP_PKEY_KEYPAIR, "DER", "PrivateKeyInfo",
                            "provider=" OUR_PROVIDER, &p8len)) == NULL) {
        printf("FAIL (%s keygen or PKCS#8 encode)\n",
               hybrid_sig_table[i].hybrid_name);
        ERR_print_errors_fp(stdout);
        failed++;
        goto end;
    }
    if ((big = OPENSSL_zalloc(n)) == NULL || p8len >= n - 1) {
        printf("FAIL: alloc\n");
        failed++;
        goto end;
    }
    memcpy(big, p8, p8len);
    at = decode_der(dctx, 0, big, n - 1);
    past = decode_der(dctx, 0, big, n);
    memset(big, 0xAB, n);
    big[0] = 0x30;                       /* looks like the start of a SEQUENCE */
    spki = decode_der(dctx, 1, big, n);
    ERR_clear_error();
    if (at == NULL) {
        printf("FAIL: %zu bytes (at the cap) did not decode\n", n - 1);
        failed++;
    } else if (past != NULL || spki != NULL) {
        printf("FAIL: %zu bytes (past the cap) decoded to a key\n", n);
        failed++;
    } else {
        printf("PASS\n");
        passed++;
    }
end:
    EVP_PKEY_free(k);
    EVP_PKEY_free(at);
    EVP_PKEY_free(past);
    EVP_PKEY_free(spki);
    OPENSSL_clear_free(p8, p8len);
    OPENSSL_clear_free(big, n);
}

/* Over the cap, our decoders decline input they cannot yet tell is theirs
 * rather than fail, because OpenSSL stops the decoder chain at the first
 * decoder that fails: another provider's large key must still decode. With
 * every provider eligible, a genuine EC PKCS#8 padded past the cap decodes (the
 * default provider reads the first object only). */
static void check_oversize_foreign(OSSL_LIB_CTX *ctx)
{
    const size_t n = (size_t)HYBRID_MAX_KEY_DER + 1;
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(ctx, NULL, "EC", "P-256"), *got = NULL;
    OSSL_DECODER_CTX *d = NULL;
    unsigned char *p8 = NULL, *big = NULL;
    const unsigned char *p;
    size_t p8len = 0, l = n;

    printf("  %-28s padded past the cap -> still decodes ... ", "id-ecPublicKey");
    fflush(stdout);
    tests++;
    if (ec == NULL
            || (p8 = encode(ec, EVP_PKEY_KEYPAIR, "DER", "PrivateKeyInfo",
                            NULL, &p8len)) == NULL
            || (big = OPENSSL_zalloc(n)) == NULL || p8len >= n) {
        printf("FAIL: setup (EC keygen / PKCS#8 encode)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto end;
    }
    memcpy(big, p8, p8len);
    p = big;
    d = OSSL_DECODER_CTX_new_for_pkey(&got, "DER", "PrivateKeyInfo", NULL,
                                      EVP_PKEY_KEYPAIR, ctx, NULL);
    if (d == NULL || OSSL_DECODER_from_data(d, &p, &l) <= 0
            || got == NULL || !EVP_PKEY_is_a(got, "EC")) {
        printf("FAIL: our decoders stopped the chain\n");
        ERR_print_errors_fp(stdout);
        failed++;
    } else {
        printf("PASS\n");
        passed++;
    }
end:
    ERR_clear_error();
    OSSL_DECODER_CTX_free(d);
    EVP_PKEY_free(got);
    EVP_PKEY_free(ec);
    OPENSSL_clear_free(p8, p8len);
    OPENSSL_clear_free(big, n);
}

/* A well-formed SPKI with an OID none of our families claims (a real P-256
 * key) is declined by our decoders: no hybrid key, no crash. */
static void check_foreign_oid(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx)
{
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(ctx, NULL, "EC", "P-256"), *got = NULL;
    unsigned char *spki = NULL;
    size_t len = 0;

    printf("  %-28s foreign-OID SPKI -> declined ... ", "id-ecPublicKey");
    fflush(stdout);
    tests++;
    if (ec == NULL || (spki = encode(ec, EVP_PKEY_PUBLIC_KEY, "DER",
                                     "SubjectPublicKeyInfo", NULL, &len)) == NULL) {
        printf("FAIL: setup (EC keygen / SPKI encode)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto end;
    }
    got = decode_der(dctx, 1, spki, len);
    ERR_clear_error();
    if (got == NULL) {
        printf("PASS (not ours, declined)\n");
        passed++;
    } else {
        printf("FAIL: the hybrid decoder claimed a foreign key\n");
        failed++;
    }
end:
    OPENSSL_free(spki);
    EVP_PKEY_free(ec);
    EVP_PKEY_free(got);
}

/* Both malformed-OID-routed checks for one OID (NULL: not key-file encodable). */
static void check_oid(OSSL_LIB_CTX *dctx, const char *oid)
{
    if (oid == NULL)
        return;
    check_malformed_spki_oid(dctx, oid);
    check_malformed_p8(dctx, oid);
}

/* Hybrid key as the SECOND object of a multi-object PEM, decoded via
 * the generic PEM private-key API. */
static void check_multiobj(OSSL_LIB_CTX *ctx, const char *alg)
{
    EVP_PKEY *k = NULL, *ec = NULL, *got = NULL;
    unsigned char *hpem = NULL, *ecpem = NULL, *buf = NULL;
    size_t hlen = 0, eclen = 0;
    BIO *bio = NULL;

    printf("  %-28s multi-object PEM (not first) ... ", alg);
    fflush(stdout);
    tests++;

    if (hybrid_test_skip_unavailable(ctx, ctx, alg)) {
        skipped++; tests--;
        goto end;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = keygen(ctx, alg)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto end;
    }
    /* Leading unrelated object: an EC public key -- NOT a private key, so the
     * generic PEM private-key reader must skip it. */
    ec = EVP_PKEY_Q_keygen(ctx, NULL, "EC", "P-256");
    hpem = encode(k, EVP_PKEY_KEYPAIR, "PEM", "PrivateKeyInfo", "provider=" OUR_PROVIDER,
                  &hlen);
    ecpem = encode(ec, EVP_PKEY_PUBLIC_KEY, "PEM", "SubjectPublicKeyInfo", NULL,
                   &eclen);
    if (ec == NULL || hpem == NULL || ecpem == NULL) {
        printf("FAIL: setup (EC keygen / PEM encode)\n");
        ERR_print_errors_fp(stdout); failed++;
        goto end;
    }

    if ((buf = OPENSSL_malloc(eclen + hlen)) == NULL)
        goto end;
    memcpy(buf, ecpem, eclen);           /* unrelated object first */
    memcpy(buf + eclen, hpem, hlen);     /* our key second */

    bio = BIO_new_mem_buf(buf, (int)(eclen + hlen));
    if (bio == NULL
            || PEM_read_bio_PrivateKey_ex(bio, &got, NULL, NULL, ctx, NULL) == NULL
            || got == NULL) {
        printf("FAIL: generic PEM read did not return a key\n");
        ERR_print_errors_fp(stdout); failed++;
        goto end;
    }
    if (EVP_PKEY_eq(k, got) != 1) {
        printf("FAIL: decoded key is not our hybrid key\n");
        failed++;
        goto end;
    }
    printf("PASS (leading object skipped, our key decoded)\n");
    passed++;
end:
    OPENSSL_free(hpem);
    OPENSSL_free(ecpem);
    OPENSSL_free(buf);
    BIO_free(bio);
    EVP_PKEY_free(k);
    EVP_PKEY_free(ec);
    EVP_PKEY_free(got);
}

/* Malformed SPKI DER must fail cleanly, no crash, no key. */
static void check_malformed(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx,
                            const char *alg)
{
    EVP_PKEY *k = NULL, *got = NULL;
    unsigned char *spki = NULL;
    unsigned char garbage[64];
    size_t spkilen = 0;

    printf("  %-28s malformed SPKI -> clean fail ... ", alg);
    fflush(stdout);
    tests++;

    if (hybrid_test_skip_unavailable(ctx, ctx, alg)) {
        skipped++; tests--;
        goto end;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = keygen(ctx, alg)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto end;
    }
    if ((spki = encode(k, EVP_PKEY_PUBLIC_KEY, "DER", "SubjectPublicKeyInfo",
                       "provider=" OUR_PROVIDER, &spkilen)) == NULL || spkilen < 8) {
        printf("FAIL: SPKI encode\n"); ERR_print_errors_fp(stdout); failed++;
        goto end;
    }

    /* (a) truncated to half length. */
    got = decode_der(dctx, 1, spki, spkilen / 2);
    ERR_clear_error();
    if (got != NULL) {
        printf("FAIL: truncated SPKI decoded to a key\n");
        failed++;
        goto end;
    }

    /* (b) pure garbage. */
    memset(garbage, 0xAB, sizeof(garbage));
    got = decode_der(dctx, 1, garbage, sizeof(garbage));
    ERR_clear_error();
    if (got != NULL) {
        printf("FAIL: garbage decoded to a key\n");
        failed++;
        goto end;
    }
    printf("PASS (no key, no crash)\n");
    passed++;
end:
    OPENSSL_free(spki);
    EVP_PKEY_free(k);
    EVP_PKEY_free(got);
}

/*
 * 6. Classical component pinning. The classical half of a key file is a DER
 *    blob that names its own key type, so a well-formed key of the WRONG type,
 *    curve or RSA size could be spliced in. For every row whose classical
 *    component is DER-encoded (EC/RSA), splice a mismatched key (another curve,
 *    or RSA-1024) into a genuine key's blob: the decoder must refuse it. The
 *    hybrid signature rows also splice in a key of the other type (same-size
 *    DH for RSA, RSA for EC; private slot only, as an EC public point is not
 *    DER) and the genuine DER followed by one byte: component_conforms and the
 *    trailing-data checks of hybrid_component_d2i_priv / _d2i_rsa_pub must
 *    refuse them. The
 *    unmodified re-spliced blob must still decode (control), so the rejection
 *    is the mismatch, not the harness.
 */
/* A classical key that does NOT fit the row: RSA-1024 (below every RSA row)
 * for an RSA slot, else an EC key on a different curve (P-384 for a P-256 row,
 * P-256 otherwise -- also a same-size mismatch for the brainpool rows). */
static EVP_PKEY *mismatched_classical(OSSL_LIB_CTX *ctx, int is_rsa,
                                      const char *group)
{
    if (is_rsa)
        return EVP_PKEY_Q_keygen(ctx, NULL, "RSA", (size_t)1024);
    return EVP_PKEY_Q_keygen(ctx, NULL, "EC",
                             group != NULL && strcmp(group, "P-256") == 0
                                 ? "P-384" : "P-256");
}

/* A well-formed classical key of the OTHER type than the slot's, for a slot
 * holding `der`. For an RSA slot a DH key of the same size (an ffdhe group,
 * RFC 7919), so only the type check can refuse it: a size or curve check
 * would pass it. An EC slot's group check already refuses any non-EC key, so
 * there RSA-1024 serves. */
static EVP_PKEY *other_type_classical(OSSL_LIB_CTX *ctx, int is_rsa,
                                      const unsigned char *der, size_t len)
{
    const unsigned char *p = der;
    EVP_PKEY *rsa, *k = NULL;
    EVP_PKEY_CTX *g;
    char grp[16];

    if (!is_rsa)
        return EVP_PKEY_Q_keygen(ctx, NULL, "RSA", (size_t)1024);
    if (len > LONG_MAX
            || (rsa = d2i_AutoPrivateKey_ex(NULL, &p, (long)len, ctx, NULL)) == NULL)
        return NULL;
    snprintf(grp, sizeof(grp), "ffdhe%d", EVP_PKEY_get_bits(rsa));
    EVP_PKEY_free(rsa);
    g = EVP_PKEY_CTX_new_from_name(ctx, "DH", NULL);
    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
            || EVP_PKEY_CTX_set_group_name(g, grp) <= 0
            || EVP_PKEY_keygen(g, &k) <= 0)
        k = NULL;
    EVP_PKEY_CTX_free(g);
    return k;
}

/* A copy of der[0..len) followed by one zero byte. Caller OPENSSL_clear_free. */
static unsigned char *with_trailing_byte(const unsigned char *der, size_t len,
                                         size_t *outlen)
{
    unsigned char *b = OPENSSL_zalloc(len + 1);

    if (b == NULL)
        return NULL;
    memcpy(b, der, len);
    *outlen = len + 1;
    return b;
}

/* The provider's inner key blob (PKCS#8 privateKey octets -- inside an inner
 * OCTET STRING when octet_wrap, as the hybrid families write it; directly for
 * composite -- or SPKI bits) of `k`, as a fresh copy (caller OPENSSL_free). */
static unsigned char *key_blob(EVP_PKEY *k, int pub, int octet_wrap,
                               size_t *len)
{
    size_t derlen = 0;
    unsigned char *der = encode(k, pub ? EVP_PKEY_PUBLIC_KEY : EVP_PKEY_KEYPAIR,
                                "DER", pub ? "SubjectPublicKeyInfo"
                                           : "PrivateKeyInfo",
                                "provider=" OUR_PROVIDER, &derlen);
    const unsigned char *p = der, *data = NULL;
    unsigned char *out = NULL;
    X509_PUBKEY *xp = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    ASN1_OCTET_STRING *oct = NULL;
    int dlen = 0;

    if (der == NULL)
        return NULL;
    if (pub) {
        if ((xp = d2i_X509_PUBKEY(NULL, &p, (long)derlen)) != NULL
                && X509_PUBKEY_get0_param(NULL, &data, &dlen, NULL, xp))
            out = OPENSSL_memdup(data, (size_t)dlen);
    } else if ((p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)derlen)) != NULL
               && PKCS8_pkey_get0(NULL, &data, &dlen, NULL, p8)) {
        if (!octet_wrap) {
            out = OPENSSL_memdup(data, (size_t)dlen);
        } else if ((oct = d2i_ASN1_OCTET_STRING(NULL, &data, dlen)) != NULL) {
            out = OPENSSL_memdup(ASN1_STRING_get0_data(oct),
                                 hybrid_asn1_string_length(oct));
            dlen = (int)hybrid_asn1_string_length(oct);
        }
    }
    if (out != NULL)
        *len = (size_t)dlen;
    ERR_clear_error();
    ASN1_STRING_clear_free(oct);
    PKCS8_PRIV_KEY_INFO_free(p8);
    X509_PUBKEY_free(xp);
    OPENSSL_clear_free(der, derlen);
    return out;
}

/* A classical component's on-wire bytes, as the encoders write them:
 * i2d_PrivateKey (private) or i2d_PublicKey (RSA public). */
static unsigned char *classical_der(EVP_PKEY *k, int pub, size_t *len)
{
    unsigned char *der = NULL;
    int n = pub ? i2d_PublicKey(k, &der) : i2d_PrivateKey(k, &der);

    if (n <= 0)
        return NULL;
    *len = (size_t)n;
    return der;
}

/* 1 iff the blob, wrapped as `oid`'s SPKI (pub) or PKCS#8, decodes to a key. */
static int blob_decodes(OSSL_LIB_CTX *dctx, const char *oid, int pub,
                        int octet_wrap, const unsigned char *blob, size_t len)
{
    size_t derlen = 0;
    unsigned char *der = pub ? make_spki(oid, blob, len, &derlen)
                             : make_p8_wrap(oid, octet_wrap, blob, len, &derlen);
    EVP_PKEY *got = NULL;

    if (der != NULL)
        got = decode_der(dctx, pub, der, derlen);
    ERR_clear_error();
    EVP_PKEY_free(got);
    OPENSSL_clear_free(der, derlen);
    return got != NULL;
}

/* head || mid || tail, with mid's length written as a UINT32 prefix when
 * `prefix` is set (the hybrid slot-1 layout). Caller OPENSSL_clear_free. */
static unsigned char *splice(int prefix, const unsigned char *head, size_t hl,
                             const unsigned char *mid, size_t ml,
                             const unsigned char *tail, size_t tl, size_t *len)
{
    size_t pl = prefix ? 4 : 0;
    unsigned char *b = OPENSSL_malloc(pl + hl + ml + tl);

    if (b == NULL)
        return NULL;
    if (prefix) {
        b[0] = (unsigned char)(ml >> 24); b[1] = (unsigned char)(ml >> 16);
        b[2] = (unsigned char)(ml >> 8);  b[3] = (unsigned char)ml;
    }
    if (hl > 0)                          /* memcpy from NULL is UB even for 0 */
        memcpy(b + pl, head, hl);
    if (ml > 0)
        memcpy(b + pl + hl, mid, ml);
    if (tl > 0)
        memcpy(b + pl + hl + ml, tail, tl);
    *len = pl + hl + ml + tl;
    return b;
}

/* Record one pinning case: the re-spliced original (orig) must decode and the
 * mismatched splice (bad) must not. NULL buffers are a setup failure. */
static int pin_case(OSSL_LIB_CTX *dctx, const char *oid, int pub,
                    int octet_wrap, const char *what,
                    const unsigned char *orig, size_t ol,
                    const unsigned char *bad, size_t bl)
{
    if (orig == NULL || bad == NULL) {
        printf("FAIL: setup (%s)\n", what);
        ERR_print_errors_fp(stdout);
        return 0;
    }
    if (!blob_decodes(dctx, oid, pub, octet_wrap, orig, ol)) {
        printf("FAIL: control (%s): unmodified blob did not decode\n", what);
        return 0;
    }
    if (blob_decodes(dctx, oid, pub, octet_wrap, bad, bl)) {
        printf("FAIL: %s: spoiled classical component accepted\n", what);
        return 0;
    }
    return 1;
}

/* Hybrid signatures: slot-symmetric UINT32(len1) || slot1 || slot2, either slot
 * may be the classical one; RSA additionally in the SPKI (RSAPublicKey DER). */
static void check_pin_hybrid_sig(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx,
                                 const HYBRID_SIG_INFO *row)
{
    const char *grp[2] = { row->alg1_group, row->alg2_group };
    /* DER-encoded classical slots: EC (a group) or RSA. */
    int rsa[2] = { strcmp(row->alg1_name, "RSA") == 0,
                   strcmp(row->alg2_name, "RSA") == 0 };
    int der[2] = { rsa[0] || strcmp(row->alg1_name, "EC") == 0,
                   rsa[1] || strcmp(row->alg2_name, "EC") == 0 };
    EVP_PKEY *k = NULL;
    int slot, pub, all = 1;

    if (!der[0] && !der[1])
        return;
    printf("  %-28s spoiled classical -> refused ... ", row->hybrid_name);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, row->hybrid_name)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = keygen(ctx, row->hybrid_name)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    for (slot = 0; slot < 2; slot++) {
        EVP_PKEY *sub;

        if (!der[slot])
            continue;
        sub = mismatched_classical(ctx, rsa[slot], grp[slot]);
        for (pub = 0; pub <= 1; pub++) {
            static const char *const spoil[3] = { "curve/size", "key type",
                                                  "trailing byte" };
            unsigned char *blob;
            size_t bl = 0, l1;
            int v;

            /* An EC public point goes through a group-pinned fromdata already;
             * only RSA's public half is self-describing DER. */
            if (pub && !rsa[slot])
                continue;
            blob = key_blob(k, pub, 1, &bl);
            for (v = 0; v < 3; v++) {
                unsigned char *sd = NULL, *orig = NULL, *bad = NULL;
                size_t sl = 0, ol = 0, xl = 0;
                char what[64];

                /* The other type's public half is not DER-pinned (above). */
                if (pub && v == 1)
                    continue;
                if (blob != NULL && bl >= 4) {
                    l1 = ((size_t)blob[0] << 24) | ((size_t)blob[1] << 16)
                       | ((size_t)blob[2] << 8) | blob[3];
                    if (l1 <= bl - 4) {
                        const unsigned char *s1 = blob + 4, *s2 = blob + 4 + l1;
                        size_t l2 = bl - 4 - l1;

                        orig = splice(1, NULL, 0, s1, l1, s2, l2, &ol);
                        const unsigned char *gs = slot == 0 ? s1 : s2;
                        size_t gl = slot == 0 ? l1 : l2;

                        if (v == 0 && sub != NULL) {
                            sd = classical_der(sub, pub, &sl);
                        } else if (v == 1) {
                            EVP_PKEY *o = other_type_classical(ctx, rsa[slot],
                                                               gs, gl);

                            if (o != NULL)
                                sd = classical_der(o, 0, &sl);
                            EVP_PKEY_free(o);
                        } else if (v == 2) {
                            sd = with_trailing_byte(gs, gl, &sl);
                        }
                        if (sd != NULL)
                            bad = slot == 0
                                ? splice(1, NULL, 0, sd, sl, s2, l2, &xl)
                                : splice(1, NULL, 0, s1, l1, sd, sl, &xl);
                    }
                }
                snprintf(what, sizeof(what), "%s slot, %s",
                         pub ? "public" : "private", spoil[v]);
                all &= pin_case(dctx, row->oid, pub, 1, what, orig, ol,
                                bad, xl);
                OPENSSL_clear_free(orig, ol);
                OPENSSL_clear_free(bad, xl);
                OPENSSL_clear_free(sd, sl);
            }
            OPENSSL_clear_free(blob, bl);
        }
        EVP_PKEY_free(sub);
    }
    if (all) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    EVP_PKEY_free(k);
}

#ifdef HYBRID_COMPOSITE
/* Length of `param` on a throwaway `pq_alg` key: the fixed PQ prefix length of
 * a composite blob (the provider discovers it the same way). */
static size_t pq_param_len(OSSL_LIB_CTX *ctx, const char *pq_alg,
                           const char *param)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, pq_alg, NULL);
    EVP_PKEY *t = NULL;
    size_t n = 0;

    if (c != NULL && EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_keygen(c, &t) > 0)
        EVP_PKEY_get_octet_string_param(t, param, NULL, 0, &n);
    EVP_PKEY_free(t);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return n;
}

/* Composite (sig and KEM): pq || trad, the PQ part at a fixed length. */
static void check_pin_composite(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx,
                                const char *name, const char *oid,
                                const char *pq_alg,
                                const char *pq_priv_param,
                                const char *trad_alg, const char *trad_group,
                                int trad_rsa_bits)
{
    EVP_PKEY *k = NULL, *sub = NULL;
    int is_rsa = trad_rsa_bits != 0, pub, all = 1;

    /* DER-encoded classical: RSA (any padding) or EC; Ed/X are raw. */
    if (oid == NULL || !(is_rsa || strcmp(trad_alg, "EC") == 0))
        return;
    printf("  %-28s mismatched classical -> refused ... ", name);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, name)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = keygen(ctx, name)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    sub = mismatched_classical(ctx, is_rsa, trad_group);
    for (pub = 0; pub <= 1; pub++) {
        unsigned char *blob, *sd = NULL, *bad = NULL;
        size_t bl = 0, sl = 0, xl = 0;
        size_t pqn = pq_param_len(ctx, pq_alg, pub ? OSSL_PKEY_PARAM_PUB_KEY
                                                   : pq_priv_param);

        if (pub && !is_rsa)
            continue;                    /* see check_pin_hybrid_sig */
        blob = key_blob(k, pub, 0, &bl);
        if (sub != NULL)
            sd = classical_der(sub, pub, &sl);
        if (blob != NULL && sd != NULL && pqn > 0 && pqn < bl)
            bad = splice(0, blob, pqn, sd, sl, NULL, 0, &xl);
        all &= pin_case(dctx, oid, pub, 0,
                        pub ? "public trad" : "private trad",
                        blob, bl, bad, xl);
        OPENSSL_clear_free(bad, xl);
        OPENSSL_clear_free(sd, sl);
        OPENSSL_clear_free(blob, bl);
    }
    if (all) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    EVP_PKEY_free(sub);
    EVP_PKEY_free(k);
}

/* 1 iff `blob` imports as a raw public key of `name` (keymgmt import). */
static int raw_pub_imports(OSSL_LIB_CTX *ctx, const char *name,
                           unsigned char *blob, size_t len)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, name, "provider=" OUR_PROVIDER);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, blob,
                                             len);
    p[1] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p) <= 0)
        k = NULL;
    ERR_clear_error();
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    return k != NULL;
}

/*
 * 8. Composite EC point form. Both composite specs (sec. 4) require the EC
 *    public key as an uncompressed point. For every composite row with an EC
 *    component, the genuine public key (pq || 0x04 || X || Y) is rewritten with
 *    the same point compressed ((0x02 | y parity) || X, shorter) and in hybrid
 *    form ((0x06 | y parity) || X || Y, the same length); EC itself would take
 *    either. Both must be refused by the SPKI decoder and by raw import; the
 *    genuine key must pass both (control).
 */
static void check_ec_point_form(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx,
                                const char *name, const char *oid,
                                const char *pq_alg, const char *trad_alg)
{
    EVP_PKEY *k = NULL;
    unsigned char *blob = NULL, *form = NULL;
    size_t bl = 0, pqn, tl, coord;
    const char *bad = NULL;
    int f;

    if (oid == NULL || strcmp(trad_alg, "EC") != 0)
        return;
    printf("  %-28s non-uncompressed EC point -> refused ... ", name);
    fflush(stdout);
    tests++;
    if (hybrid_test_skip_unavailable(ctx, ctx, name)) {
        skipped++; tests--;
        return;
    }
    /* Prerequisites probed above: a keygen failure is a FAIL. */
    if ((k = keygen(ctx, name)) == NULL) {
        printf("FAIL (keygen)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        return;
    }
    pqn = pq_param_len(ctx, pq_alg, OSSL_PKEY_PARAM_PUB_KEY);
    blob = key_blob(k, 1, 0, &bl);
    if (blob == NULL || pqn == 0 || pqn >= bl
            || (tl = bl - pqn) % 2 == 0
            || blob[pqn] != POINT_CONVERSION_UNCOMPRESSED
            || (form = OPENSSL_malloc(bl)) == NULL) {
        bad = "setup: no uncompressed point after the PQ key";
        goto end;
    }
    if (!blob_decodes(dctx, oid, 1, 0, blob, bl)
            || !raw_pub_imports(ctx, name, blob, bl)) {
        bad = "control: the genuine key was refused";
        goto end;
    }
    coord = (tl - 1) / 2;
    for (f = 0; f < 2 && bad == NULL; f++) {
        /* f == 0: compressed, X only; f == 1: hybrid form, X and Y. */
        size_t fl = pqn + 1 + coord + (f == 1 ? coord : 0);
        unsigned char parity = blob[bl - 1] & 1;

        memcpy(form, blob, fl);
        form[pqn] = (unsigned char)((f == 0 ? POINT_CONVERSION_COMPRESSED
                                            : POINT_CONVERSION_HYBRID)
                                     | parity);
        if (blob_decodes(dctx, oid, 1, 0, form, fl))
            bad = f == 0 ? "compressed point decoded"
                         : "hybrid-form point decoded";
        else if (raw_pub_imports(ctx, name, form, fl))
            bad = f == 0 ? "compressed point imported"
                         : "hybrid-form point imported";
    }
end:
    if (bad == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        failed++;
    }
    OPENSSL_free(form);
    OPENSSL_free(blob);
    EVP_PKEY_free(k);
}
#endif

/* 7. A byte after the inner OCTET STRING inside the privateKey octets (the
 * hybrid families' double wrap). Returns 0 if `alg` cannot be checked here (no
 * key, or no PKCS#8 encoder: hybrid KEMs without HYBRID_KEM_ENCODERS), so the
 * caller can try the family's next row; 1 once it was checked. */
static int check_inner_trailing(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx,
                                const char *alg, const char *oid)
{
    int checked = 0;

    EVP_PKEY *k = NULL, *got = NULL;
    unsigned char *blob = NULL, *inner = NULL, *wrap = NULL;
    ASN1_OCTET_STRING *oct = NULL;
    size_t bloblen = 0, wraplen = 0, innerlen = 0;
    int n;

    if ((k = keygen(ctx, alg)) == NULL
            || (blob = key_blob(k, 0, 1, &bloblen)) == NULL) {
        ERR_clear_error();
        goto end;
    }
    checked = 1;
    printf("  %-28s byte after inner blob -> refused ... ", alg);
    fflush(stdout);
    tests++;
    /* OCTET STRING(blob), with one spare byte allocated for the extra byte. */
    if ((oct = ASN1_OCTET_STRING_new()) == NULL
            || !hybrid_asn1_octet_set(oct, blob, bloblen)
            || (n = i2d_ASN1_OCTET_STRING(oct, NULL)) <= 0
            || (inner = OPENSSL_zalloc((size_t)n + 1)) == NULL) {
        printf("FAIL: could not rebuild the inner blob\n");
        failed++;
        goto end;
    }
    {
        unsigned char *q = inner;

        innerlen = (size_t)i2d_ASN1_OCTET_STRING(oct, &q);
    }
    if ((wrap = make_p8_wrap(oid, 0, inner, innerlen, &wraplen)) == NULL
            || (got = decode_der(dctx, 0, wrap, wraplen)) == NULL) {
        printf("FAIL: rebuilt PKCS#8 does not decode (control)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto end;
    }
    EVP_PKEY_free(got);
    OPENSSL_free(wrap);
    wrap = make_p8_wrap(oid, 0, inner, innerlen + 1, &wraplen); /* + 0x00 */
    got = wrap != NULL ? decode_der(dctx, 0, wrap, wraplen) : NULL;
    ERR_clear_error();
    if (wrap == NULL) {
        printf("FAIL: could not build PKCS#8\n");
        failed++;
    } else if (got != NULL) {
        printf("FAIL: decoded despite the extra byte\n");
        failed++;
    } else {
        printf("PASS\n");
        passed++;
    }
end:
    EVP_PKEY_free(got);
    EVP_PKEY_free(k);
    OPENSSL_clear_free(blob, bloblen);
    OPENSSL_clear_free(inner, innerlen + 1);
    OPENSSL_free(wrap);
    ASN1_STRING_clear_free(oct);
    return checked;
}

/* check_inner_trailing on the first row of a family that can be checked. */
static void check_inner_trailing_family(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *dctx,
                                        const char *family,
                                        const char *const names[],
                                        const char *const oids[], size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        if (oids[i] != NULL
                && check_inner_trailing(ctx, dctx, names[i], oids[i]))
            return;
#ifdef HYBRID_KEM_ENCODERS
    /* the encoders build: every family has an encodable row */
    printf("  %-28s byte after inner blob -> refused ... FAIL (no row has a "
           "key and a PKCS#8 encoder, in a HYBRID_KEM_ENCODERS build)\n",
           family);
    tests++;
    failed++;
#else
    /* hybrid KEMs: PKCS#8 encoders are opt-in (HYBRID_KEM_ENCODERS) */
    printf("  %-28s byte after inner blob -> refused ... SKIP (no row has a "
           "key and a PKCS#8 encoder here)\n", family);
    skipped++;
#endif
}

/*
 * --- 9. Decoders called directly, first in the chain -----------------------
 *
 * Through OSSL_DECODER, OpenSSL first routes a key to the decoders of its
 * OID's algorithm, so ours only ever see their own rows. Called directly, as
 * the first decoder of a chain, a decoder sees any OID. The decoders read only
 * through their context's bio_read_ex, so a context over memory drives them.
 */
typedef struct {
    const unsigned char *p;
    size_t left;
} MEM_IN;

static int mem_read_ex(OSSL_CORE_BIO *bio, void *data, size_t len,
                       size_t *got)
{
    MEM_IN *in = (MEM_IN *)bio;
    size_t n = len < in->left ? len : in->left;

    memcpy(data, in->p, n);
    in->p += n;
    in->left -= n;
    *got = n;
    return 1;
}

/* A data callback that never loads the key: it returns `ret` and counts its
 * calls. */
typedef struct {
    int ret, calls;
} NO_LOAD;

static int no_load_cb(const OSSL_PARAM params[], void *arg)
{
    NO_LOAD *nl = arg;

    nl->calls++;
    return nl->ret;
}

/* Decoder `d` run directly on `der` with a callback returning `ret`: its
 * result, and in *calls how often it handed a key back. */
static int direct_decode(OSSL_PROVIDER *prov, const OSSL_DISPATCH *d,
                         const unsigned char *der, size_t len, int ret,
                         int *calls)
{
    OSSL_FUNC_decoder_decode_fn *decode = NULL;
    NO_LOAD nl;
    HYBRID_DEC_CTX c;
    MEM_IN in;
    int r;

    for (; d->function_id != 0; d++)
        if (d->function_id == OSSL_FUNC_DECODER_DECODE)
            decode = (OSSL_FUNC_decoder_decode_fn *)d->function;
    if (decode == NULL)
        return -1;
    c.provctx = OSSL_PROVIDER_get0_provider_ctx(prov);
    c.bio_read_ex = mem_read_ex;
    in.p = der;
    in.left = len;
    nl.ret = ret;
    nl.calls = 0;
    r = decode(&c, (OSSL_CORE_BIO *)&in, 0, no_load_cb, &nl, NULL, NULL);
    *calls = nl.calls;
    return r;
}

/* 1 iff the first name of the "n1:n2:..." list `names` is `name`. */
static int first_name_is(const char *names, const char *name)
{
    size_t n = strcspn(names, ":");

    return strlen(name) == n && strncmp(names, name, n) == 0;
}

/* The provider's decoder for `name` taking `structure`, or NULL. */
static const OSSL_DISPATCH *decoder_for(const OSSL_ALGORITHM *decs,
                                        const char *name,
                                        const char *structure)
{
    char want[64];

    snprintf(want, sizeof(want), "structure=%s", structure);
    for (; decs != NULL && decs->algorithm_names != NULL; decs++)
        if (first_name_is(decs->algorithm_names, name)
                && strstr(decs->property_definition, want) != NULL)
            return decs->implementation;
    return NULL;
}

/* 1 iff the provider serves a keymgmt for `name`. */
static int keymgmt_served(const OSSL_ALGORITHM *kms, const char *name)
{
    for (; kms != NULL && kms->algorithm_names != NULL; kms++)
        if (first_name_is(kms->algorithm_names, name))
            return 1;
    return 0;
}

/* The rows with OIDs of one table, for the direct-call checks; room for
 * every row. A row's form picks its hand-back path in the decoder (hybrid
 * KEMs: seeded key or component blob); 9a runs once per form. */
#ifdef HYBRID_COMPOSITE
# define ROWS_MAX (HYBRID_SIG_ALG_COUNT + HYBRID_KEM_ALG_COUNT \
                   + COMPOSITE_SIG_ALG_COUNT + COMPOSITE_KEM_ALG_COUNT)
#else
# define ROWS_MAX (HYBRID_SIG_ALG_COUNT + HYBRID_KEM_ALG_COUNT)
#endif
#define FORMS_MAX 2

typedef struct {
    const char *what;
    int composite;                      /* which decoder pair serves it */
    size_t n;
    const char *name[ROWS_MAX], *oid[ROWS_MAX];
    int form[ROWS_MAX];
} ROWS;

static void rows_add(ROWS *r, const char *name, const char *oid, int form)
{
    if (oid != NULL) {
        r->name[r->n] = name;
        r->oid[r->n] = oid;
        r->form[r->n++] = form;
    }
}

static const char *const st[2] = { "SubjectPublicKeyInfo", "PrivateKeyInfo" };

/* One key of row `name`, encoded and decoded directly in both structures by
 * its own decoders, with a callback that never loads it (returning 0, then
 * 1). 1 iff each decode handed back once and returned the callback's
 * result; a key left with the decoder must be freed (LSan). */
static int direct_unloaded_row(OSSL_LIB_CTX *ctx, OSSL_PROVIDER *prov,
                               const OSSL_ALGORITHM *decs, const char *name)
{
    EVP_PKEY *k = keygen(ctx, name);
    int s, ret, calls, ok = k != NULL;

    if (k == NULL)
        printf("\n    FAIL: %s keygen", name);
    for (s = 0; ok && s < 2; s++) {
        size_t len = 0;
        unsigned char *der = encode(k, s == 0 ? EVP_PKEY_PUBLIC_KEY
                                              : EVP_PKEY_KEYPAIR,
                                    "DER", st[s], "provider=" OUR_PROVIDER,
                                    &len);

        if (der == NULL) {
            printf("\n    FAIL: %s %s encode", name, st[s]);
            ok = 0;
        }
        for (ret = 0; ok && ret <= 1; ret++)
            if (direct_decode(prov, decoder_for(decs, name, st[s]), der, len,
                              ret, &calls) != ret
                    || calls != 1) {
                printf("\n    FAIL: %s %s, callback returning %d: no single"
                       " hand-back", name, st[s], ret);
                ok = 0;
            }
        OPENSSL_free(der);
    }
    EVP_PKEY_free(k);
    return ok;
}

/*
 * 9a. A decoded key the core does not take (the callback never loads it) is
 * freed by the decoder, whatever the callback returns, and the decoder
 * returns the callback's result. A leak shows under LSan (sanitize CI legs).
 * Run on the first row of each form that the provider serves with key files
 * (keymgmt + decoders here) and that is available (hybrid_test_unavailable);
 * that row must keygen and encode.
 */
static void check_direct_unloaded(OSSL_LIB_CTX *ctx, OSSL_PROVIDER *prov,
                                  const OSSL_ALGORITHM *decs,
                                  const OSSL_ALGORITHM *kms, const ROWS *r)
{
    const char *done[FORMS_MAX] = { NULL };
    size_t i;
    int f, all = 1, ran = 0;

    printf("  %-28s unloaded key is freed ... ", r->what);
    fflush(stdout);
    tests++;
    for (i = 0; i < r->n; i++) {
        f = r->form[i];
        if (done[f] != NULL || !keymgmt_served(kms, r->name[i])
                || decoder_for(decs, r->name[i], st[0]) == NULL
                || decoder_for(decs, r->name[i], st[1]) == NULL
                || hybrid_test_unavailable(ctx, ctx, r->name[i]) != NULL)
            continue;
        done[f] = r->name[i];
        ran++;
        all &= direct_unloaded_row(ctx, prov, decs, r->name[i]);
    }
    ERR_clear_error();
    if (ran == 0) {
        /* Not served with key files by this build, or a component no loaded
         * provider offers (both probed above). */
        printf("SKIP (no row served with key files and available here)\n");
        skipped++; tests--;
    } else if (all) {
        printf("PASS (%s%s%s)\n", done[0] != NULL ? done[0] : "",
               done[0] != NULL && done[1] != NULL ? ", " : "",
               done[1] != NULL ? done[1] : "");
        passed++;
    } else {
        printf("\n");
        failed++;
    }
}

/* The decoder for `structure` that the rows of every group with this
 * `composite` flag share: any served row's. */
static const OSSL_DISPATCH *shared_decoder(const OSSL_ALGORITHM *decs,
                                           const ROWS *rows, size_t ng,
                                           int composite,
                                           const char *structure)
{
    const OSSL_DISPATCH *d = NULL;
    size_t g, i;

    for (g = 0; g < ng; g++)
        for (i = 0; d == NULL && rows[g].composite == composite
                    && i < rows[g].n; i++)
            d = decoder_for(decs, rows[g].name[i], structure);
    return d;
}

/*
 * 9b. A row this instance withdrew (cede-to-default, or not servable by this
 * OpenSSL) has no keymgmt here, so its keys are not ours: its family's
 * decoders decline them (return 1, no hand-back), whatever the key bytes.
 * Every row with an OID, all families.
 */
static void check_direct_withdrawn(OSSL_PROVIDER *prov,
                                   const OSSL_ALGORITHM *decs,
                                   const OSSL_ALGORITHM *kms,
                                   const ROWS *rows, size_t ng)
{
    static const unsigned char junk[64] = { 0 };
    size_t g, i, len, n = 0;
    int s, calls, all = 1;

    printf("  %-28s withdrawn rows declined ... ", "all families");
    fflush(stdout);
    tests++;
    for (g = 0; g < ng; g++) {
        const ROWS *r = &rows[g];

        for (i = 0; i < r->n; i++) {
            if (keymgmt_served(kms, r->name[i]))
                continue;
            n++;
            for (s = 0; s < 2; s++) {
                const OSSL_DISPATCH *d = shared_decoder(decs, rows, ng,
                                                        r->composite, st[s]);
                unsigned char *der = s == 0
                    ? make_spki(r->oid[i], junk, sizeof(junk), &len)
                    : make_p8(r->oid[i], junk, sizeof(junk), &len);

                if (d == NULL || der == NULL
                        || direct_decode(prov, d, der, len, 1, &calls) != 1
                        || calls != 0) {
                    printf("\n    FAIL: %s %s not declined%s", r->name[i],
                           st[s], d == NULL ? " (no served decoder)" : "");
                    all = 0;
                }
                OPENSSL_free(der);
            }
        }
    }
    ERR_clear_error();
    if (n == 0) {
        /* Nothing to decline: every row with an OID is served by this build
         * (OpenSSL 3.5+ withdraws only the four MLX KEMs, which carry no
         * OID). */
        printf("SKIP (every row with an OID is served here)\n");
        skipped++; tests--;
    } else if (all) {
        printf("PASS (%zu rows)\n", n);
        passed++;
    } else {
        printf("\n");
        failed++;
    }
}

static void check_direct(OSSL_LIB_CTX *ctx, OSSL_PROVIDER *prov)
{
    static ROWS rows[4];
    const OSSL_ALGORITHM *decs, *kms;
    size_t i, ng = 0;
    int nc;

    rows[ng].what = "hybrid signatures";
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        rows_add(&rows[ng], hybrid_sig_table[i].hybrid_name,
                 hybrid_sig_table[i].oid, 0);
    ng++;
    rows[ng].what = "hybrid KEMs";
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        rows_add(&rows[ng], hybrid_kem_table[i].hybrid_name,
                 hybrid_kem_table[i].oid, HYBRID_KEM_ROW_SEEDED(i) ? 1 : 0);
    ng++;
#ifdef HYBRID_COMPOSITE
    rows[ng].what = "composite signatures";
    rows[ng].composite = 1;
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        rows_add(&rows[ng], composite_sig_table[i].name,
                 composite_sig_table[i].oid, 0);
    ng++;
    rows[ng].what = "composite KEMs";
    rows[ng].composite = 1;
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        rows_add(&rows[ng], composite_kem_table[i].name,
                 composite_kem_table[i].oid, 0);
    ng++;
#endif
    decs = OSSL_PROVIDER_query_operation(prov, OSSL_OP_DECODER, &nc);
    kms = OSSL_PROVIDER_query_operation(prov, OSSL_OP_KEYMGMT, &nc);
    for (i = 0; i < ng; i++)
        check_direct_unloaded(ctx, prov, decs, kms, &rows[i]);
    check_direct_withdrawn(prov, decs, kms, rows, ng);
    OSSL_PROVIDER_unquery_operation(prov, OSSL_OP_DECODER, decs);
    OSSL_PROVIDER_unquery_operation(prov, OSSL_OP_KEYMGMT, kms);
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    OSSL_LIB_CTX *dctx;
    OSSL_PROVIDER *hyb;
    size_t i;
    int with_peers;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || (hyb = hybrid_test_load(ctx, OUR_PROVIDER)) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    hybrid_test_roles_load(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD);
    with_peers = hybrid_test_roles_load(ctx, HYBRID_TEST_EXP) > 0;
    ERR_clear_error();
    if ((dctx = make_dec_ctx(mods, with_peers)) == NULL) {
        fprintf(stderr, "failed to set up the decode context\n");
        ERR_print_errors_fp(stderr);
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("decoder robustness: external + malformed inputs\n");
    printf("========================================================\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        /* An operation-only row (no OID) has no SPKI encoding to malform, so the
         * decoder-robustness premise does not apply. No shipped sig row is
         * operation-only (the §3.4 PQ/PQ rows now carry a private-use OID), but
         * the guard stays for the runtime-declared hybrids #112 will add. */
        if (hybrid_sig_table[i].oid == NULL)
            continue;
        check_multiobj(ctx, hybrid_sig_table[i].hybrid_name);
        check_malformed(ctx, dctx, hybrid_sig_table[i].hybrid_name);
        check_oid(dctx, hybrid_sig_table[i].oid);
    }
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        check_oid(dctx, hybrid_kem_table[i].oid);
    {
        static const char *sn[HYBRID_SIG_ALG_COUNT], *so[HYBRID_SIG_ALG_COUNT];
        static const char *kn[HYBRID_KEM_ALG_COUNT], *ko[HYBRID_KEM_ALG_COUNT];

        for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
            sn[i] = hybrid_sig_table[i].hybrid_name;
            so[i] = hybrid_sig_table[i].oid;
        }
        for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
            kn[i] = hybrid_kem_table[i].hybrid_name;
            ko[i] = hybrid_kem_table[i].oid;
        }
        check_inner_trailing_family(ctx, dctx, "hybrid signatures", sn, so,
                                    HYBRID_SIG_ALG_COUNT);
        check_inner_trailing_family(ctx, dctx, "hybrid KEMs", kn, ko,
                                    HYBRID_KEM_ALG_COUNT);
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        check_multiobj(ctx, composite_sig_table[i].name);
        check_malformed(ctx, dctx, composite_sig_table[i].name);
        check_oid(dctx, composite_sig_table[i].oid);
    }
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        check_oid(dctx, composite_kem_table[i].oid);
#endif
    check_oversize(ctx, dctx);
    check_oversize_foreign(ctx);
    check_foreign_oid(ctx, dctx);

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (hybrid_sig_table[i].oid != NULL)
            check_pin_hybrid_sig(ctx, dctx, &hybrid_sig_table[i]);
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        check_pin_composite(ctx, dctx, composite_sig_table[i].name,
                            composite_sig_table[i].oid,
                            composite_sig_table[i].pq_alg,
                            composite_sig_table[i].pq_priv_param,
                            composite_sig_table[i].trad_alg,
                            composite_sig_table[i].trad_group,
                            composite_sig_table[i].trad_rsa_bits);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        check_pin_composite(ctx, dctx, composite_kem_table[i].name,
                            composite_kem_table[i].oid,
                            composite_kem_table[i].pq_alg,
                            composite_kem_table[i].pq_priv_param,
                            composite_kem_table[i].trad_alg,
                            composite_kem_table[i].trad_group,
                            composite_kem_table[i].trad_rsa_bits);
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        check_ec_point_form(ctx, dctx, composite_sig_table[i].name,
                            composite_sig_table[i].oid,
                            composite_sig_table[i].pq_alg,
                            composite_sig_table[i].trad_alg);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        check_ec_point_form(ctx, dctx, composite_kem_table[i].name,
                            composite_kem_table[i].oid,
                            composite_kem_table[i].pq_alg,
                            composite_kem_table[i].trad_alg);
#endif
    check_direct(ctx, hyb);

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    OSSL_LIB_CTX_free(dctx);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
