/*
 * Copyright 2026 The hybrid-provider Authors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_TLS_UTIL_H
#define HYBRID_TEST_TLS_UTIL_H

/*
 * In-process TLS 1.3 handshakes over memory BIOs, shared by the TLS tests.
 * A failed handshake reports the step that failed, so a FAIL line tells a
 * name the other side does not know from a code point both sides map
 * differently from a real keying-material mismatch.
 */

#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "cert_util.h"    /* hybrid_test_cert_set_cn */

/* Room for the failed-step text of hybrid_test_tls_handshake(). */
#define HYBRID_TEST_TLS_WHY_MAX 128

/* A self-signed P-256 server certificate and its key, made in `libctx`. */
static inline int hybrid_test_tls_server_cert(OSSL_LIB_CTX *libctx,
                                              EVP_PKEY **pkey_out,
                                              X509 **cert_out)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(libctx, NULL, "EC", "P-256");
    X509 *cert = NULL;

    if (pkey == NULL || (cert = X509_new_ex(libctx, NULL)) == NULL)
        goto err;
    if (!X509_set_version(cert, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert),
                               HYBRID_TEST_CERT_VALIDITY_SECS) == NULL
            || !X509_set_pubkey(cert, pkey)
            || !hybrid_test_cert_set_cn(cert, "hybrid-test")
            || !X509_sign(cert, pkey, EVP_sha256()))
        goto err;
    *pkey_out = pkey;
    *cert_out = cert;
    return 1;
err:
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return 0;
}

/*
 * A TLS 1.3 handshake restricted to `group`: server in srv_libctx/srv_propq,
 * client in cli_libctx/cli_propq. Returns 1 if it completes, the negotiated
 * group is `expect_codepoint` on both ends (0: not checked), and the exported
 * keying material matches. Otherwise writes the failed step to why[whysz]
 * (HYBRID_TEST_TLS_WHY_MAX) and returns 0; OpenSSL's error queue is kept.
 */
static inline int hybrid_test_tls_handshake(OSSL_LIB_CTX *srv_libctx,
                                            const char *srv_propq,
                                            OSSL_LIB_CTX *cli_libctx,
                                            const char *cli_propq,
                                            const char *group,
                                            int expect_codepoint,
                                            char *why, size_t whysz)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    BIO *c2s = NULL, *s2c = NULL;
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    unsigned char skm[32], ckm[32];
    static const char label[] = "hybrid-provider test";
    int i, sg, cg, ret = 0;
    const char *stage = "server certificate";

    if (!hybrid_test_tls_server_cert(srv_libctx, &pkey, &cert))
        goto end;

    stage = "SSL_CTX setup";
    sctx = SSL_CTX_new_ex(srv_libctx, srv_propq, TLS_server_method());
    cctx = SSL_CTX_new_ex(cli_libctx, cli_propq, TLS_client_method());
    if (sctx == NULL || cctx == NULL
            || SSL_CTX_use_certificate(sctx, cert) <= 0
            || SSL_CTX_use_PrivateKey(sctx, pkey) <= 0
            || !SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION))
        goto end;

    /* Restrict both ends to the single group under test. */
    stage = "set1_groups_list";
    if (!SSL_CTX_set1_groups_list(sctx, group)
            || !SSL_CTX_set1_groups_list(cctx, group))
        goto end;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    stage = "SSL / BIO setup";
    server = SSL_new(sctx);
    client = SSL_new(cctx);
    if (server == NULL || client == NULL)
        goto end;
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);
    /* Shared memory BIOs: data written by one end is read by the other. */
    c2s = BIO_new(BIO_s_mem());
    s2c = BIO_new(BIO_s_mem());
    if (c2s == NULL || s2c == NULL || !BIO_up_ref(c2s) || !BIO_up_ref(s2c))
        goto end;
    SSL_set_bio(client, s2c, c2s); /* client reads s2c, writes c2s */
    SSL_set_bio(server, c2s, s2c); /* server reads c2s, writes s2c */

    /* Both ends know the name; whether they map it to the same code point
     * shows only here ("no suitable key share" when they do not). */
    stage = "handshake";
    for (i = 0; i < 50; i++) {
        int cf = SSL_is_init_finished(client);
        int sf = SSL_is_init_finished(server);

        if (cf && sf)
            break;
        if (!cf) {
            int r = SSL_do_handshake(client);
            int e = SSL_get_error(client, r);

            if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                goto end;
        }
        if (!sf) {
            int r = SSL_do_handshake(server);
            int e = SSL_get_error(server, r);

            if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                goto end;
        }
    }
    stage = "handshake (did not finish)";
    if (!SSL_is_init_finished(client) || !SSL_is_init_finished(server))
        goto end;

    /*
     * SSL_get_negotiated_group() returns TLSEXT_nid_unknown (0x1000000) OR'd
     * with the wire code point for groups that have no OpenSSL NID, as these
     * hybrids do: compare the low 16 bits.
     */
    sg = SSL_get_negotiated_group(server) & 0xFFFF;
    cg = SSL_get_negotiated_group(client) & 0xFFFF;
    if (expect_codepoint != 0 && (sg != expect_codepoint || cg != expect_codepoint)) {
        snprintf(why, whysz, "negotiated group: server 0x%04x, client 0x%04x, "
                 "expected 0x%04x", (unsigned)sg, (unsigned)cg,
                 (unsigned)expect_codepoint);
        stage = NULL;
        goto end;
    }

    stage = "export_keying_material";
    if (SSL_export_keying_material(server, skm, sizeof(skm), label,
                                   sizeof(label) - 1, NULL, 0, 0) != 1
            || SSL_export_keying_material(client, ckm, sizeof(ckm), label,
                                          sizeof(label) - 1, NULL, 0, 0) != 1)
        goto end;
    stage = "keying material differs between server and client";
    if (memcmp(skm, ckm, sizeof(skm)) != 0)
        goto end;
    ret = 1;
end:
    if (ret != 1 && stage != NULL)
        snprintf(why, whysz, "%s", stage);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return ret;
}

#endif /* HYBRID_TEST_TLS_UTIL_H */
