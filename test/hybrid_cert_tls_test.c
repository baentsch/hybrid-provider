/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * End-to-end PQ-hybrid / composite signature certificate over TLS 1.3 (in-process,
 * memory BIOs).
 *
 * For each signature whose components are available, generate a key and a
 * self-signed certificate signed with that key, run a TLS 1.3 handshake where the
 * server authenticates with that certificate and the client verifies it, and
 * assert that (a) the handshake completes, (b) the client accepts the chain
 * (X509_V_OK), and (c) the CertificateVerify was made with that signature
 * algorithm (SSL_get_peer_signature_type_nid == the algorithm's NID).
 *
 * APPLICATION CONTEXT: the app libctx loads only `default` + `hybrid`; the
 * hybrid provider sources its components from a PRIVATE component context
 * (component-providers/component-path) of all role providers (prov_util.h:
 * classical, standardized PQ, experimental peers):
 *   - ML-DSA hybrids and the LAMPS composite combos take ML-DSA from a
 *     standardized-PQ provider;
 *   - hybrids over research PQ signatures (Falcon, MAYO, UOV, SNOVA, MQOM2, ...)
 *     take their PQ component from whichever peer serves it, inside the private
 *     context, so no peer enters the app libctx.
 *
 * Why the peers stay out of the app libctx (issue #14): a peer may register the
 * *same* hybrid keytype names as the hybrid provider. With both in one libctx,
 * libssl's add_provider_sigalgs() keeps a provider's TLS-SIGALG advertisement
 * only if the unqualified EVP_KEYMGMT_fetch(keytype) resolves back to that same
 * provider (ssl/t1_lib.c). For a shared name that fetch can resolve to the peer,
 * so OUR advertisements are silently discarded, and a sigalg the peer does not
 * advertise then fails cert-type classification ("unknown certificate type").
 * Keeping the peers in the hybrid provider's own libctx makes hybrid the sole
 * advertiser in the app libctx.
 *
 * Beyond the self-handshake (both ends the hybrid provider), each row is also
 * handshaked, in both directions, against every peer whose own TLS-SIGALG
 * capability advertises that name at the same code point: the peer parses the
 * certificate in ITS context (each peer has its own, with default) and
 * verifies the hybrid signature with its own implementation. Fails if a
 * configured peer cannot be loaded. And each row's certificate signature is
 * tampered in each of its two halves: X509_verify must reject both.
 *
 * Exercises the whole chain for every row with a TLS code point: the TLS-SIGALG
 * capability (hybrid_caps.c / composite_caps.c), the signature AlgorithmIdentifier,
 * and the OID registration at provider init. Rows self-skip only when their
 * components are genuinely absent (composite off, no ML-DSA on 3.4, or no peer
 * serving the research bases).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "hybrid_asn1_compat.h" /* hybrid_asn1_string_length (4.1 deprecation shim) */
#include "hybrid_prov.h"       /* hybrid_sig_table — drive the list from the master */
#include "cert_util.h"         /* hybrid_test_cert_set_cn */
#include "tmp_util.h"          /* hybrid_test_tmpfile */
#include "prov_util.h"         /* hybrid_test_load/peers/require_peer/libctx_free */
#include "composite_prov.h"    /* composite_sig_table (data only; self-skips if the
                                * provider was built without composite) */

static int tests, passed, failed, skipped;

/*
 * App libctx: default + hybrid only, with the hybrid provider configured to
 * source its PQ components from a private context of all role providers (prov_util.h).
 * This keeps the peers out of the app libctx (see the file header / issue #14) so
 * the hybrid provider is the sole TLS-SIGALG advertiser for the shared hybrid
 * names. module_dir defaults to OPENSSL_MODULES (where ctest points it).
 */
static OSSL_LIB_CTX *make_app_ctx(void)
{
    char comp[HYBRID_TEST_LIST_BUF * 3];
    const char *module_dir = getenv("OPENSSL_MODULES");
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    FILE *f;

    if (module_dir == NULL)
        module_dir = ".";
    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_cert_tls")) == NULL)
        return NULL;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\ndefault = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\nactivate = 1\n"
            "component-providers = %s\n"
            "component-path = %s\n",
            module_dir, hybrid_test_component_providers(comp, sizeof(comp)),
            module_dir);
    fclose(f);

    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && !OSSL_LIB_CTX_load_config(libctx, cnf)) {
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
    }
    remove(cnf);
    return libctx;
}

/* Generate a keypair + self-signed cert signed with that key (one-shot). */
static int make_cert(OSSL_LIB_CTX *libctx, const char *propq, const char *alg,
                     EVP_PKEY **pkey_out, X509 **cert_out)
{
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(libctx, alg, propq);
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int ok = 0;

    if (g == NULL || EVP_PKEY_keygen_init(g) <= 0
            || EVP_PKEY_keygen(g, &pkey) <= 0)
        goto end;                                   /* components unavailable */
    if ((cert = X509_new_ex(libctx, NULL)) == NULL
            || !X509_set_version(cert, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert), 31536000L) == NULL
            || !X509_set_pubkey(cert, pkey))
        goto end;
    if (!hybrid_test_cert_set_cn(cert, "hybrid-cert")
            || X509_sign(cert, pkey, NULL) == 0)   /* NULL md: one-shot sig */
        goto end;
    *pkey_out = pkey; pkey = NULL;
    *cert_out = cert; cert = NULL;
    ok = 1;
end:
    EVP_PKEY_CTX_free(g);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return ok;
}

/* Drive the client/server SSL objects to completion over a shared memory-BIO
 * pair. Returns 1 on a completed handshake. */
static int pump(SSL *server, SSL *client)
{
    int i;

    for (i = 0; i < 50; i++) {
        int cs = SSL_do_handshake(client);
        int ss = SSL_do_handshake(server);

        if (cs == 1 && ss == 1)
            return 1;
        if (cs <= 0 && SSL_get_error(client, cs) != SSL_ERROR_WANT_READ
                && SSL_get_error(client, cs) != SSL_ERROR_WANT_WRITE)
            return 0;
        if (ss <= 0 && SSL_get_error(server, ss) != SSL_ERROR_WANT_READ
                && SSL_get_error(server, ss) != SSL_ERROR_WANT_WRITE)
            return 0;
    }
    return 0;
}

/* An interop peer: an external provider in its own context (with default for
 * what it does not serve), and the TLS-SIGALG names (restricted to our rows)
 * it advertises, with code points: its own statement of what it takes over
 * TLS. */
typedef struct {
    const char *name;           /* provider name, as loaded */
    OSSL_LIB_CTX *ctx;
    char propq[HYBRID_TEST_PROPQ_MAX]; /* "provider=<name>" */
    struct { const char *name; unsigned int id; } sigalg[
        HYBRID_SIG_ALG_COUNT + COMPOSITE_SIG_ALG_COUNT];
    size_t n_sigalg;
} PEER;

static PEER peer[HYBRID_TEST_LIST_MAX];
static size_t n_peer;

static const char *row_name(const char *advertised)
{
    size_t i;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (strcmp(hybrid_sig_table[i].hybrid_name, advertised) == 0)
            return hybrid_sig_table[i].hybrid_name;
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (strcmp(composite_sig_table[i].name, advertised) == 0)
            return composite_sig_table[i].name;
    return NULL;
}

#ifdef OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT   /* 3.2+; no hybrid sigs below */
static int collect_sigalg(const OSSL_PARAM params[], void *arg)
{
    const OSSL_PARAM *pn =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_NAME);
    const OSSL_PARAM *pc =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT);
    PEER *pr = arg;
    const char *name = NULL, *row;
    unsigned int id = 0;

    if (pn == NULL || pc == NULL || !OSSL_PARAM_get_utf8_string_ptr(pn, &name)
            || !OSSL_PARAM_get_uint(pc, &id)
            || (row = row_name(name)) == NULL
            || pr->n_sigalg >= sizeof(pr->sigalg) / sizeof(pr->sigalg[0]))
        return 1;
    pr->sigalg[pr->n_sigalg].name = row;   /* the table's string, not the
                                            * capability's transient one */
    pr->sigalg[pr->n_sigalg++].id = id;
    return 1;
}
#else
static int collect_sigalg(const OSSL_PARAM params[], void *arg)
{
    (void)params;
    (void)arg;
    return 1;
}
#endif

static int peer_advertises(const PEER *pr, const char *name, int codepoint)
{
    size_t i;

    for (i = 0; i < pr->n_sigalg; i++)
        if (strcmp(pr->sigalg[i].name, name) == 0)
            return (int)pr->sigalg[i].id == codepoint;
    return 0;
}

/* A certificate parsed from DER in `libctx` (so a peer verifies it with ITS
 * provider's implementation, not the one that made it). */
static X509 *parse_cert(const unsigned char *der, long len, OSSL_LIB_CTX *libctx)
{
    const unsigned char *p = der;

    return (X509 *)ASN1_item_d2i_ex(NULL, &p, len, ASN1_ITEM_rptr(X509),
                                    libctx, NULL);
}

static X509 *reparse_cert(X509 *cert, OSSL_LIB_CTX *libctx)
{
    unsigned char *der = NULL;
    int len = i2d_X509(cert, &der);
    X509 *out = len > 0 ? parse_cert(der, len, libctx) : NULL;

    OPENSSL_free(der);
    return out;
}

/* TLS 1.3 handshake: the server (in slib) authenticates with pkey/cert, the
 * client (in clib) trusts ccert and requires verification. Success needs the
 * chain to verify and CertificateVerify to use the row's signature algorithm. */
static int cert_handshake(OSSL_LIB_CTX *slib, EVP_PKEY *pkey, X509 *cert,
                          OSSL_LIB_CTX *clib, X509 *ccert, int want_nid)
{
    SSL_CTX *sctx = SSL_CTX_new_ex(slib, NULL, TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new_ex(clib, NULL, TLS_client_method());
    SSL *s = NULL, *c = NULL;
    BIO *cbio = NULL, *sbio = NULL;
    int nid = 0, ok = 0;

    if (sctx == NULL || cctx == NULL
            || SSL_CTX_use_certificate(sctx, cert) <= 0
            || SSL_CTX_use_PrivateKey(sctx, pkey) <= 0
            || !SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION)
            || X509_STORE_add_cert(SSL_CTX_get_cert_store(cctx), ccert) <= 0)
        goto end;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    s = SSL_new(sctx);
    c = SSL_new(cctx);
    if (s == NULL || c == NULL || !BIO_new_bio_pair(&cbio, 0, &sbio, 0))
        goto end;
    SSL_set_accept_state(s);
    SSL_set_connect_state(c);
    SSL_set_bio(c, cbio, cbio);     /* takes ownership */
    SSL_set_bio(s, sbio, sbio);
    cbio = sbio = NULL;
    ok = pump(s, c)
         && SSL_get_verify_result(c) == X509_V_OK
         && SSL_get_peer_signature_type_nid(c, &nid) && nid == want_nid;
end:
    if (!ok)
        ERR_print_errors_fp(stdout);
    BIO_free(cbio);
    BIO_free(sbio);
    SSL_free(s);
    SSL_free(c);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return ok;
}

/* The certificate verifies under its key, and a flipped bit in either half of
 * its signature makes it fail. Offset `first` is the first byte of the first
 * component's signature inside the signature value, the last byte lies in the
 * second. Works on the DER (the signature value is the last bytes of a
 * certificate), so it needs no write access to the opaque ASN.1 string. */
static int cert_sig_tamper_rejected(OSSL_LIB_CTX *libctx, X509 *cert,
                                    EVP_PKEY *pkey, size_t first)
{
    const ASN1_BIT_STRING *sig;
    unsigned char *der = NULL;
    size_t len, dlen, pos[2], k;
    int ok = X509_verify(cert, pkey) == 1;
    int n = i2d_X509(cert, &der);

    X509_get0_signature(&sig, NULL, cert);
    len = hybrid_asn1_string_length(sig);
    dlen = n > 0 ? (size_t)n : 0;
    if (!ok || dlen <= len || len <= first) {
        OPENSSL_free(der);
        return 0;
    }
    pos[0] = dlen - len + first;
    pos[1] = dlen - 1;
    for (k = 0; ok && k < 2; k++) {
        X509 *bad;

        der[pos[k]] ^= 0x01;
        bad = parse_cert(der, (long)dlen, libctx);
        der[pos[k]] ^= 0x01;
        ok = bad != NULL && X509_verify(bad, pkey) != 1;
        X509_free(bad);
        ERR_clear_error();
    }
    OPENSSL_free(der);
    return ok;
}

static void sub(const char *alg, const char *what, int ok)
{
    tests++;
    printf("  %-22s %s ... %s\n", alg, what, ok ? "PASS" : "FAIL");
    if (ok)
        passed++;
    else
        failed++;
}

/* `first`: offset of the first signature component inside a signature of this
 * family (hybrid: past the 4-byte length prefix; composite: 0). */
static void check(OSSL_LIB_CTX *libctx, const char *propq, const char *alg,
                  int codepoint, size_t first)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int want_nid = OBJ_sn2nid(alg);
    size_t k;

    tests++;
    printf("  %-22s cert over TLS 1.3 ... ", alg);
    fflush(stdout);

    if (!make_cert(libctx, propq, alg, &pkey, &cert)) {
        printf("SKIP (provider/components unavailable)\n");
        skipped++; tests--;
        ERR_clear_error();
        goto done;
    }
    if (!cert_handshake(libctx, pkey, cert, libctx, cert, want_nid)) {
        printf("FAIL\n");
        failed++;
        goto done;
    }
    printf("PASS (peer sig=%s)\n", OBJ_nid2sn(want_nid));
    passed++;

    sub(alg, "cert signature: tampered in either half is rejected",
        cert_sig_tamper_rejected(libctx, cert, pkey, first));

    /* Every external peer that advertises this sigalg at our code point. */
    for (k = 0; k < n_peer; k++) {
        const PEER *pr = &peer[k];
        X509 *peer_view, *peer_cert = NULL, *our_view = NULL;
        EVP_PKEY *peer_key = NULL;
        char what[HYBRID_TEST_LABEL_MAX];

        if (!peer_advertises(pr, alg, codepoint))
            continue;
        peer_view = reparse_cert(cert, pr->ctx);
        snprintf(what, sizeof(what), "hybrid server <-> %s client", pr->name);
        sub(alg, what, peer_view != NULL
            && cert_handshake(libctx, pkey, cert, pr->ctx, peer_view,
                              want_nid));
        snprintf(what, sizeof(what), "%s server <-> hybrid client", pr->name);
        sub(alg, what,
            make_cert(pr->ctx, pr->propq, alg, &peer_key, &peer_cert)
            && (our_view = reparse_cert(peer_cert, libctx)) != NULL
            && cert_handshake(pr->ctx, peer_key, peer_cert, libctx, our_view,
                              want_nid));
        X509_free(peer_view);
        X509_free(our_view);
        X509_free(peer_cert);
        EVP_PKEY_free(peer_key);
        ERR_clear_error();
    }
done:
    EVP_PKEY_free(pkey);
    X509_free(cert);
}

int main(void)
{
    HYBRID_TEST_LIST ext;
    OSSL_LIB_CTX *ctx = NULL;
    size_t i;
    int rc = 1;

    /* The peers (standardized-PQ providers, then experimental peers):
     * required, each in its own context on the default provider as the
     * platform base. One that advertises no hybrid sigalg is simply never
     * selected. */
    if (hybrid_test_pq_sources(&ext) == 0) {
        fprintf(stderr, "no usable HYBRID_TEST_STD_PQ_PEERS / "
                        "HYBRID_TEST_EXP_PEERS lists\n");
        return 1;
    }
    for (i = 0; i < ext.n; i++) {
        PEER *pr = &peer[n_peer++];
        OSSL_PROVIDER *p;

        pr->name = ext.name[i];
        if ((pr->ctx = OSSL_LIB_CTX_new()) == NULL
                || hybrid_test_load(pr->ctx, "default") == NULL
                || (p = hybrid_test_require_peer(pr->ctx, pr->name,
                                                 "hybrid_cert_tls_test")) == NULL)
            goto end;
        hybrid_test_propq(pr->propq, OSSL_PROVIDER_get0_name(p), 0);
        OSSL_PROVIDER_get_capabilities(p, "TLS-SIGALG", collect_sigalg, pr);
    }
    /*
     * The app libctx holds default + hybrid only; the hybrid provider sources
     * its PQ base from a private component context of all role providers (see
     * make_app_ctx() and the file header). Keeping the peers out of the app
     * libctx makes hybrid the sole TLS-SIGALG advertiser for the shared hybrid
     * names, so every hybrid (OV_Is included) classifies as a TLS cert
     * (issue #14). Rows still self-skip when their base is genuinely absent.
     */
    if ((ctx = make_app_ctx()) == NULL) {
        fprintf(stderr, "failed to build app libctx (default + hybrid)\n");
        ERR_print_errors_fp(stderr);
        goto end;
    }

    printf("PQ-hybrid / composite signature certificates over TLS 1.3\n");
    printf("========================================================\n");
    /*
     * Drive the list from the master tables rather than a hand-kept static list:
     * every hybrid and composite signature that carries a TLS SignatureScheme
     * code point is exercised.
     */
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (hybrid_sig_table[i].tls_codepoint != 0)
            check(ctx, "provider=hybrid", hybrid_sig_table[i].hybrid_name,
                  hybrid_sig_table[i].tls_codepoint, sizeof(uint32_t));
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (composite_sig_table[i].tls_codepoint != 0)
            check(ctx, "provider=hybrid", composite_sig_table[i].name,
                  composite_sig_table[i].tls_codepoint, 0);
    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    rc = failed == 0 ? 0 : 1;
end:
    for (i = 0; i < n_peer; i++)
        hybrid_test_libctx_free(peer[i].ctx);
    OSSL_LIB_CTX_free(ctx);
    return rc;
}
